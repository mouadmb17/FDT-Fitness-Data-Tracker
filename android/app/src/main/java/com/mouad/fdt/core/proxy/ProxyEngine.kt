package com.mouad.fdt.core.proxy

import com.mouad.fdt.core.inspect.ByteReader
import com.mouad.fdt.core.inspect.Http
import com.mouad.fdt.core.inspect.HttpParseException
import com.mouad.fdt.core.inspect.PiiDetector
import com.mouad.fdt.core.inspect.TlsHello
import com.mouad.fdt.core.model.AppIdentity
import com.mouad.fdt.core.model.ConnectionRecord
import com.mouad.fdt.core.model.HttpExchange
import com.mouad.fdt.core.model.Transport
import com.mouad.fdt.core.net.DnsCache
import com.mouad.fdt.core.net.intToInet
import com.mouad.fdt.core.net.ipToString
import com.mouad.fdt.core.policy.Policy
import com.mouad.fdt.core.store.CaptureStore
import com.mouad.fdt.core.tls.CertAuthority
import com.mouad.fdt.core.tls.SslEngineStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** En Android: VpnService.protect(), para que nuestras conexiones salientes no vuelvan a la TUN. */
fun interface SocketProtector { fun protect(socket: Socket): Boolean }

/** Quién abrió la conexión app:clientPort -> remoteIp:remotePort. */
fun interface AppResolver { fun resolve(clientPort: Int, remoteIp: Int, remotePort: Int): AppIdentity }

/**
 * El corazón del proxy: recibe cada conexión TCP de una app (ya redirigida por [com.mouad.fdt.core.net.TcpNat]),
 * decide qué es (HTTP, TLS u otro), la inspecciona, aplica las reglas y la reenvía al servidor real.
 */
class ProxyEngine(
    val store: CaptureStore,
    val policy: Policy,
    val detector: PiiDetector,
    val dnsCache: DnsCache,
    private val protector: SocketProtector,
    private val resolver: AppResolver,
    @Volatile var ca: CertAuthority?,
) {
    /** Fábrica TLS hacia el servidor real. Valida certificados con los del sistema (no se relaja nada). */
    @Volatile var upstreamSsl: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
    /** Dirección real a la que conectar (en Android, siempre el destino original). Solo se cambia en pruebas. */
    @Volatile var dialer: (ip: Int, port: Int) -> InetSocketAddress = { ip, port -> InetSocketAddress(intToInet(ip), port) }
    val pool: ExecutorService = Executors.newCachedThreadPool { r -> Thread(r, "fdt-conn").apply { isDaemon = true } }

    /** uid|host -> hasta cuándo no reintentar MITM (la app rechazó nuestro certificado). */
    private val mitmRejected = ConcurrentHashMap<String, Long>()

    private class Upstream(val input: InputStream, val output: OutputStream, val shutdownOutput: () -> Unit, val close: () -> Unit)

    fun handle(client: Socket, dstIp: Int, dstPort: Int, clientPort: Int) {
        val app = runCatching { resolver.resolve(clientPort, dstIp, dstPort) }.getOrDefault(AppIdentity.UNKNOWN)
        val rec = store.newConnection(app, ipToString(dstIp), dstPort)
        rec.host = dnsCache.get(dstIp)
        val closers = ArrayList<() -> Unit>()
        closers += { client.close() }
        try {
            policy.checkConnection(app, rec.host)?.let { rec.blockedReason = it; rec.transport = Transport.OTRO; return }
            client.tcpNoDelay = true
            val cin = client.getInputStream()
            var buf = ByteArray(16 * 1024)
            var n = 0
            client.soTimeout = 2500
            try {
                val r = cin.read(buf)
                if (r < 0) { rec.note = "The app closed without sending data"; return }
                n = r
                if (TlsHello.looksLikeTls(buf, n)) {
                    // Completar el primer registro TLS para tener el ClientHello entero.
                    val need = TlsHello.firstRecordLength(buf, n)
                    if (need > buf.size) buf = buf.copyOf(need)
                    while (n < need) { val k = cin.read(buf, n, need - n); if (k < 0) break; n += k }
                }
            } catch (_: SocketTimeoutException) {
                // Protocolo en el que habla primero el servidor (SMTP, FTP...): seguimos sin datos.
            }
            client.soTimeout = 0
            rec.bytesUp.addAndGet(n.toLong())
            val prefix = buf.copyOf(n)
            val clientIn = PrefixedInputStream(prefix, cin)
            when {
                n > 0 && TlsHello.looksLikeTls(prefix, n) -> handleTls(rec, app, client, prefix, cin, dstIp, dstPort, closers)
                n > 0 && Http.looksLikeRequest(prefix, n) -> {
                    rec.transport = Transport.HTTP
                    val reader = ByteReader(clientIn) { rec.bytesUp.addAndGet(it.toLong()) }
                    // los bytes del prefijo ya se contaron arriba: descontar
                    rec.bytesUp.addAndGet(-n.toLong())
                    httpSession(rec, app, Transport.HTTP, reader, client.getOutputStream(), { client.shutdownOutputQuietly() }, null) {
                        val s = connect(dstIp, dstPort)
                        closers += { s.close() }
                        Upstream(s.getInputStream(), s.getOutputStream(), { s.shutdownOutputQuietly() }, { s.close() })
                    }
                }
                else -> {
                    val s = connect(dstIp, dstPort)
                    closers += { s.close() }
                    rec.transport = if (n == 0 || isMostlyText(prefix)) Transport.TCP_EN_CLARO else Transport.OTRO
                    rec.bytesUp.addAndGet(-n.toLong())
                    relay(rec, clientIn, client.getOutputStream(), { client.shutdownOutputQuietly() },
                        Upstream(s.getInputStream(), s.getOutputStream(), { s.shutdownOutputQuietly() }, { s.close() }),
                        scan = rec.transport == Transport.TCP_EN_CLARO)
                }
            }
        } catch (e: Exception) {
            if (rec.note == null) rec.note = "${e.javaClass.simpleName}: ${e.message}"
        } finally {
            rec.endedAt = System.currentTimeMillis()
            closers.forEach { runCatching { it() } }
            store.touch()
        }
    }

    // ------------------------------------------------------------------ TLS

    private fun handleTls(
        rec: ConnectionRecord, app: AppIdentity, client: Socket, hello: ByteArray, cin: InputStream,
        dstIp: Int, dstPort: Int, closers: MutableList<() -> Unit>,
    ) {
        val info = TlsHello.parse(hello, hello.size)
        rec.sni = info?.sni
        rec.alpn = info?.alpn?.joinToString(",")?.ifEmpty { null }
        if (info?.sni != null) rec.host = info.sni
        val host = rec.host
        policy.checkConnection(app, host)?.let { rec.blockedReason = it; rec.transport = Transport.HTTPS_METADATOS; return }

        val ca = this.ca
        val key = "${app.uid}|$host"
        val rejectedUntil = mitmRejected[key] ?: 0L
        val alpnOk = info == null || info.alpn.isEmpty() || "http/1.1" in info.alpn
        val sni = info?.sni
        if (ca == null || sni == null || !policy.shouldTryMitm(sni) || !alpnOk || rejectedUntil > System.currentTimeMillis()) {
            rec.transport = Transport.HTTPS_METADATOS
            if (rejectedUntil > System.currentTimeMillis()) rec.note = "Not decrypted: this app already rejected FDT's certificate for $host"
            else if (!alpnOk) rec.note = "Not decrypted: the app only offers ${info?.alpn}"
            val s = connect(dstIp, dstPort)
            closers += { s.close() }
            rec.bytesUp.addAndGet(-hello.size.toLong())
            relay(rec, PrefixedInputStream(hello, cin), client.getOutputStream(), { client.shutdownOutputQuietly() },
                Upstream(s.getInputStream(), s.getOutputStream(), { s.shutdownOutputQuietly() }, { s.close() }), scan = false)
            return
        }

        // --- MITM: hacemos de servidor para la app con un certificado firmado por nuestra CA.
        val engine = ca.serverContext(sni).createSSLEngine().apply {
            useClientMode = false
            sslParameters = sslParameters.apply { applicationProtocols = arrayOf("http/1.1") }
        }
        val tls = SslEngineStream(engine, PrefixedInputStream(hello, cin), client.getOutputStream())
        try {
            tls.handshake()
        } catch (e: Exception) {
            mitmRejected[key] = System.currentTimeMillis() + 30 * 60_000L
            rec.transport = Transport.HTTPS_NO_DESCIFRABLE
            rec.note = "The app rejected FDT's certificate (${e.message ?: e.javaClass.simpleName}). " +
                "It checks certificates properly or uses certificate pinning. Connections to $host pass through without decryption for 30 min."
            return
        }
        // --- Y de cliente para el servidor real, validando su certificado de verdad.
        val raw = connect(dstIp, dstPort)
        closers += { raw.close() }
        val up = upstreamSsl.createSocket(raw, sni, dstPort, true) as SSLSocket
        closers += { up.close() }
        up.sslParameters = up.sslParameters.apply {
            applicationProtocols = arrayOf("http/1.1")
            endpointIdentificationAlgorithm = "HTTPS"
            serverNames = listOf(SNIHostName(sni))
        }
        try {
            up.startHandshake()
        } catch (e: Exception) {
            rec.transport = Transport.HTTPS_DESCIFRADO
            rec.note = "The real server $sni presented an invalid certificate; connection closed (${e.message})"
            return
        }
        rec.transport = Transport.HTTPS_DESCIFRADO
        val upstream = Upstream(up.inputStream, up.outputStream, { runCatching { up.outputStream.flush() } }, { up.close() })
        val reader = ByteReader(tls.input) { rec.bytesUp.addAndGet(it.toLong()) }
        if (reader.peekByte() < 0) return
        httpSession(rec, app, Transport.HTTPS_DESCIFRADO, reader, tls.output, { tls.output.close() }, sni) { upstream }
    }

    // ------------------------------------------------------------------ HTTP

    private fun httpSession(
        rec: ConnectionRecord, app: AppIdentity, transport: Transport, reader: ByteReader,
        clientOut: OutputStream, shutdownClient: () -> Unit, defaultHost: String?, open: () -> Upstream,
    ) {
        var up: Upstream? = null
        var respThread: Thread? = null
        val pending = LinkedBlockingQueue<HttpExchange>()
        val scheme = if (transport == Transport.HTTP) "http" else "https"
        try {
            while (true) {
                val req = try {
                    Http.readRequest(reader) { clientOut.write("HTTP/1.1 100 Continue\r\n\r\n".toByteArray()); clientOut.flush() }
                } catch (e: HttpParseException) {
                    // Ya no es HTTP (o es HTTP malformado): reenviamos tal cual lo que quede.
                    rec.note = "Non-HTTP data after ${pending.size} request(s): ${e.message}"
                    val u = up ?: open().also { up = it; respThread = rawThread(rec, it.input, clientOut, shutdownClient) }
                    u.output.write(e.consumed); u.output.write(reader.drainBuffered()); u.output.flush()
                    copy(reader, u.output)
                    break
                } ?: break

                val hostHeader = req.header("host")
                val host = req.host ?: defaultHost ?: rec.displayHost
                if (rec.host == null) rec.host = host
                val url = if (req.target.startsWith("/")) "$scheme://${hostHeader ?: host}${req.target}" else req.target
                val findings = detector.analyzeRequest(req.method, req.target, req.headers, req.body, req.header("content-type"))
                val stored = if (req.body.size > 64 * 1024) req.body.copyOf(64 * 1024) else req.body
                val ex = store.addExchange(rec, transport, req.method, url, host, req.version, req.headers, stored,
                    req.bodyTruncated || req.body.size > stored.size, req.bodySize, findings)
                if (req.bodyNote != null) rec.note = req.bodyNote

                val block = policy.checkConnection(app, host) ?: policy.checkRequest(app, transport, findings)
                if (block != null) {
                    // Bloqueado ANTES de que salga nada hacia el servidor.
                    ex.blockedReason = block
                    ex.status = 403
                    ex.statusText = "Blocked by FDT"
                    ex.finishedAt = System.currentTimeMillis()
                    clientOut.write(Http.blockedResponse(block)); clientOut.flush()
                    store.touch()
                    break
                }
                val u = up ?: open().also { up = it; respThread = responseThread(rec, it, clientOut, shutdownClient, pending) }
                pending.put(ex)
                u.output.write(req.raw)
                if (req.remainingToStream > 0) reader.copyExactly(req.remainingToStream, u.output)
                u.output.flush()
                if (req.isUpgrade) { // WebSocket u otro: a partir de aquí, bytes crudos
                    u.output.write(reader.drainBuffered()); u.output.flush()
                    copy(reader, u.output)
                    break
                }
            }
        } catch (e: IOException) {
            if (rec.note == null) rec.note = "Connection interrupted: ${e.message}"
        } finally {
            up?.let { runCatching { it.shutdownOutput() } }
            respThread?.join(if (pending.isEmpty()) 1_000 else 60_000)
            up?.let { runCatching { it.close() } }
        }
    }

    private fun responseThread(rec: ConnectionRecord, up: Upstream, clientOut: OutputStream, shutdownClient: () -> Unit, pending: LinkedBlockingQueue<HttpExchange>): Thread {
        val t = Thread({
            val r = ByteReader(up.input) { rec.bytesDown.addAndGet(it.toLong()) }
            try {
                while (true) {
                    // La petición a la que corresponde esta respuesta se mira cuando llega la respuesta,
                    // no antes: en keep-alive la siguiente petición puede encolarse mientras esperamos.
                    val info = Http.relayResponse(r, clientOut, null, onHead = { head ->
                        if (head.status !in 100..199 || head.status == 101) pending.peek()?.let { ex ->
                            ex.status = head.status; ex.statusText = head.reason; ex.responseHeaders = head.headers
                            store.touch()
                        }
                    }, methodProvider = { pending.peek()?.method }) ?: break
                    if (info.status in 100..199 && info.status != 101) continue
                    pending.poll()?.let { ex ->
                        ex.responseBytes = info.bodyBytes; ex.finishedAt = System.currentTimeMillis()
                    }
                    store.touch()
                    if (info.status == 101) { r.copyToEnd(clientOut); break }
                }
            } catch (_: HttpParseException) {
                runCatching { clientOut.write(r.drainBuffered()); r.copyToEnd(clientOut) }
            } catch (_: IOException) {
            } finally {
                runCatching { clientOut.flush() }
                runCatching { shutdownClient() }
            }
        }, "fdt-resp")
        t.isDaemon = true
        t.start()
        return t
    }

    private fun rawThread(rec: ConnectionRecord, input: InputStream, out: OutputStream, onEnd: () -> Unit): Thread {
        val t = Thread({
            try { copyCount(input, out, rec.bytesDown) } catch (_: IOException) {} finally { runCatching { onEnd() } }
        }, "fdt-raw")
        t.isDaemon = true
        t.start()
        return t
    }

    // ------------------------------------------------------------------ relay genérico

    private fun relay(rec: ConnectionRecord, clientIn: InputStream, clientOut: OutputStream, shutdownClient: () -> Unit, up: Upstream, scan: Boolean) {
        val down = rawThread(rec, up.input, clientOut, shutdownClient)
        val sample = if (scan) ByteArrayOutputStream() else null
        try {
            val b = ByteArray(32 * 1024)
            while (true) {
                val n = clientIn.read(b)
                if (n < 0) break
                rec.bytesUp.addAndGet(n.toLong())
                if (sample != null && sample.size() < 64 * 1024) {
                    sample.write(b, 0, minOf(n, 64 * 1024 - sample.size()))
                    if (sample.size() >= 64 * 1024) { analyzeSample(rec, sample.toByteArray()); sample.reset(); sample.write(0) }
                }
                up.output.write(b, 0, n); up.output.flush()
            }
        } catch (_: IOException) {
        } finally {
            if (sample != null && sample.size() > 1) analyzeSample(rec, sample.toByteArray())
            runCatching { up.shutdownOutput() }
            down.join(60_000)
            runCatching { up.close() }
        }
    }

    private fun analyzeSample(rec: ConnectionRecord, bytes: ByteArray) {
        val f = detector.analyzeStream(bytes)
        if (f.isNotEmpty()) store.addStreamFindings(rec, f)
    }

    // ------------------------------------------------------------------ utilidades

    private fun connect(ip: Int, port: Int): Socket {
        val s = Socket()
        // bind() antes de protect(): en Android el descriptor del socket no existe hasta bind/connect.
        s.bind(null)
        if (!protector.protect(s)) { s.close(); throw IOException("VpnService.protect() failed") }
        s.tcpNoDelay = true
        s.connect(dialer(ip, port), 15_000)
        return s
    }

    private fun copy(r: ByteReader, out: OutputStream) { r.copyToEnd(out) }

    private fun copyCount(input: InputStream, out: OutputStream, counter: AtomicLong) {
        val b = ByteArray(32 * 1024)
        while (true) {
            val n = input.read(b)
            if (n < 0) break
            counter.addAndGet(n.toLong())
            out.write(b, 0, n); out.flush()
        }
    }

    private fun isMostlyText(b: ByteArray): Boolean {
        if (b.isEmpty()) return false
        val ok = b.count { val c = it.toInt() and 0xff; c == 9 || c == 10 || c == 13 || c in 32..126 }
        return ok * 100 / b.size >= 85
    }

    fun shutdown() {
        pool.shutdownNow()
        pool.awaitTermination(2, TimeUnit.SECONDS)
    }
}

/**
 * Bytes ya leídos + el resto del socket. A diferencia de SequenceInputStream, NO cierra el flujo
 * de debajo al llegar al final (cerrar el InputStream de un Socket cierra el socket entero y se
 * perderían las respuestas que aún vienen del servidor).
 */
class PrefixedInputStream(private val prefix: ByteArray, private val inner: InputStream) : InputStream() {
    private var pos = 0
    override fun read(): Int = if (pos < prefix.size) prefix[pos++].toInt() and 0xff else inner.read()
    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        if (pos < prefix.size) {
            val n = minOf(len, prefix.size - pos)
            System.arraycopy(prefix, pos, b, off, n); pos += n
            return n
        }
        return inner.read(b, off, len)
    }
    override fun available(): Int = (prefix.size - pos) + runCatching { inner.available() }.getOrDefault(0)
    override fun close() {}
}

private fun Socket.shutdownOutputQuietly() { runCatching { if (!isClosed && !isOutputShutdown) shutdownOutput() } }
