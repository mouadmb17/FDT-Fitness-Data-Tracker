package com.mouad.fdt

import com.mouad.fdt.core.export.HarExport
import com.mouad.fdt.core.inspect.MiniJson
import com.mouad.fdt.core.inspect.PiiDetector
import com.mouad.fdt.core.inspect.TlsHello
import com.mouad.fdt.core.inspect.UserCanary
import com.mouad.fdt.core.model.AppIdentity
import com.mouad.fdt.core.model.PiiCategory
import com.mouad.fdt.core.model.Transport
import com.mouad.fdt.core.net.*
import com.mouad.fdt.core.policy.AppRule
import com.mouad.fdt.core.policy.Policy
import com.mouad.fdt.core.proxy.ProxyEngine
import com.mouad.fdt.core.store.CaptureStore
import com.mouad.fdt.core.tls.CertAuthority
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.GZIPOutputStream
import javax.net.ssl.*
import kotlin.concurrent.thread

var failures = 0
fun check(cond: Boolean, msg: String) { if (cond) println("  OK   $msg") else { println("  FAIL $msg"); failures++ } }

fun checksumValid(b: ByteArray): Boolean {
    val p = Ipv4Packet(b, b.size)
    val ipOk = Checksum.finish(Checksum.sum(b, 0, p.ihl)) == 0
    var s = Checksum.sum(b, 12, 8) + (p.protocol + p.payloadLength)
    s = Checksum.sum(b, p.ihl, p.payloadLength, s)
    return ipOk && Checksum.finish(s) == 0
}

fun tcpPacket(src: Int, sp: Int, dst: Int, dp: Int, flags: Int, payload: ByteArray = ByteArray(0)): ByteArray {
    val b = Ipv4Packet.buildTcp(src, sp, dst, dp, 1000, 0, flags)
    val out = b + payload
    val p = Ipv4Packet(out, out.size)
    p.p16(2, out.size)
    p.updateChecksums()
    return out
}

val tun = parseIp("10.120.0.1")
val remote = parseIp("93.184.216.34")

fun testNat() {
    println("NAT + checksums")
    val nat = TcpNat(tun, 40000)
    val syn = tcpPacket(tun, 51515, remote, 80, TCP_SYN)
    check(checksumValid(syn), "paquete construido tiene checksums válidos")
    val p = Ipv4Packet(syn, syn.size)
    check(nat.process(p) == TcpNat.Result.Forward, "SYN de la app se reenvía")
    check(p.srcIp == remote && p.srcPort == 51515 && p.dstIp == tun && p.dstPort == 40000, "SYN reescrito hacia el proxy (R:cp -> tun:proxy)")
    check(checksumValid(syn), "checksums tras reescribir la ida")
    val s = nat.lookup(remote, 51515)
    check(s != null && s.remotePort == 80, "lookup recupera el destino original 93.184.216.34:80")
    val reply = tcpPacket(tun, 40000, remote, 51515, TCP_SYN or TCP_ACK, "hola".toByteArray())
    val rp = Ipv4Packet(reply, reply.size)
    check(nat.process(rp) == TcpNat.Result.Forward, "respuesta del proxy se reenvía")
    check(rp.srcIp == remote && rp.srcPort == 80 && rp.dstIp == tun && rp.dstPort == 51515, "respuesta reescrita (R:80 -> tun:cp)")
    check(checksumValid(reply), "checksums tras reescribir la vuelta (con datos)")
    val stray = tcpPacket(tun, 50000, remote, 443, TCP_ACK)
    val r = nat.process(Ipv4Packet(stray, stray.size))
    check(r is TcpNat.Result.Drop && r.reply != null && checksumValid(r.reply!!) && (Ipv4Packet(r.reply!!, 40).tcpFlags and TCP_RST) != 0, "segmento desconocido -> RST válido")
}

fun testDns() {
    println("DNS")
    fun query(name: String, type: Int): ByteArray {
        val o = ByteArrayOutputStream()
        o.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0))
        name.split('.').forEach { o.write(it.length); o.write(it.toByteArray()) }
        o.write(0); o.write(0); o.write(type); o.write(0); o.write(1)
        return o.toByteArray()
    }
    val q = query("api.picooc.com", Dns.TYPE_AAAA)
    val pq = Dns.parseQuestion(q, 0, q.size)
    check(pq?.name == "api.picooc.com" && pq.type == Dns.TYPE_AAAA, "parsea la pregunta AAAA")
    val empty = Dns.emptyAnswer(q, 0, pq!!)
    check((empty[2].toInt() and 0x80) != 0 && empty[7].toInt() == 0 && empty[3].toInt() and 0x0f == 0, "respuesta vacía NOERROR para AAAA")
    // respuesta A con compresión
    val qa = query("api.picooc.com", Dns.TYPE_A)
    val resp = qa.copyOf()
    resp[2] = 0x81.toByte(); resp[3] = 0x80.toByte(); resp[7] = 2
    val ans = byteArrayOf(0xc0.toByte(), 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 47, 91, 1, 2,
        0xc0.toByte(), 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 47, 91, 1, 3)
    val full = resp + ans
    val (name, ips) = Dns.parseAnswerA(full, 0, full.size)!!
    check(name == "api.picooc.com" && ips.map { ipToString(it) } == listOf("47.91.1.2", "47.91.1.3"), "parsea respuestas A comprimidas -> $ips")
    val udp = Ipv4Packet.buildUdp(parseIp("10.120.0.2"), 53, tun, 33333, full)
    check(checksumValid(udp), "datagrama UDP de respuesta con checksums válidos")
}

fun testTlsHello() {
    println("ClientHello (SNI/ALPN)")
    val eng = SSLContext.getDefault().createSSLEngine("api.picooc.com", 443)
    eng.useClientMode = true
    eng.sslParameters = eng.sslParameters.apply { serverNames = listOf(SNIHostName("api.picooc.com")); applicationProtocols = arrayOf("h2", "http/1.1") }
    val out = ByteBuffer.allocate(eng.session.packetBufferSize)
    eng.wrap(ByteBuffer.allocate(0), out)
    out.flip()
    val b = ByteArray(out.remaining()); out.get(b)
    val info = TlsHello.parse(b, b.size)
    check(TlsHello.looksLikeTls(b, b.size), "detecta TLS")
    check(info?.sni == "api.picooc.com", "SNI = ${info?.sni}")
    check(info?.alpn == listOf("h2", "http/1.1"), "ALPN = ${info?.alpn}")
    check(info?.version == "TLS 1.3", "versión = ${info?.version}")
}

fun testDetector() {
    println("Detector de datos personales")
    val md5 = MessageDigest.getInstance("MD5").digest("mouad@example.com".toByteArray()).joinToString("") { "%02x".format(it) }
    val d = PiiDetector(listOf(UserCanary("email", "mouad@example.com"), UserCanary("peso", "72.5", numeric = true), UserCanary("nombre", "Mouad")))
    val body = """{"userId":88231,"data":{"weight":72.5,"bodyFatRate":18.2,"bmi":23.1,"muscle":55.3,"impedance":512,
        "items":[{"type":"visceralFat","value":7}]},"user":{"nickName":"Mouad","birthday":"1999-05-02","sex":1,
        "email":"mouad@example.com"},"loc":{"lat":41.3874,"lng":2.1686},"mac":"AA:BB:CC:11:22:33","event":{"name":"screen_view"}}"""
    val f = d.analyzeRequest("POST", "/v1/measure/upload?uid=88231&em=$md5&token=abcdef1234567890XYZ",
        listOf("Host" to "api.picooc.com", "Authorization" to "Basic " + java.util.Base64.getEncoder().encodeToString("mouad:secreto".toByteArray()),
            "Cookie" to "JSESSIONID=ABCDEF123456; theme=dark", "Content-Type" to "application/json"),
        body.toByteArray(), "application/json")
    f.forEach { println("       · [${it.confidence}] ${it.category.name} ${it.key} = ${PiiDetector.mask(it.value)} (${it.reason})") }
    fun has(cat: PiiCategory, key: String) = f.any { it.category == cat && it.key.contains(key) }
    check(has(PiiCategory.SALUD, "weight"), "peso")
    check(has(PiiCategory.SALUD, "bodyFatRate"), "grasa corporal en clave compuesta")
    check(has(PiiCategory.SALUD, "bmi"), "IMC")
    check(has(PiiCategory.SALUD, "impedance"), "impedancia (báscula)")
    check(has(PiiCategory.SALUD, "visceralFat"), "patrón {type, value}")
    check(has(PiiCategory.IDENTIDAD, "birthday"), "fecha de nacimiento")
    check(has(PiiCategory.CONTACTO, "email"), "email")
    check(has(PiiCategory.UBICACION, "lat") && has(PiiCategory.UBICACION, "lng"), "coordenadas")
    check(has(PiiCategory.DISPOSITIVO, "mac"), "MAC")
    check(has(PiiCategory.CREDENCIAL, "Authorization") && f.first { it.key == "Authorization" }.reason.contains("mouad"), "Basic auth decodificado")
    check(has(PiiCategory.CREDENCIAL, "token"), "token en query")
    check(f.any { it.category == PiiCategory.PROPIO && it.reason.contains("MD5") }, "tu email como hash MD5")
    check(f.any { it.category == PiiCategory.PROPIO && it.reason.contains("peso") }, "tu peso (numérico)")
    check(f.none { it.key == "event.name" && it.confidence >= 60 }, "no marca event.name=screen_view como nombre")

    val form = d.analyzeRequest("POST", "/login", listOf("Content-Type" to "application/x-www-form-urlencoded"),
        "username=mouad&password=hunter2&phone=%2B34612345678".toByteArray(), "application/x-www-form-urlencoded")
    check(form.any { it.category == PiiCategory.CREDENCIAL && it.key == "password" && it.confidence >= 85 }, "contraseña en formulario")
    check(form.any { it.category == PiiCategory.CONTACTO && it.key == "phone" }, "teléfono URL-encoded")
    val clean = PiiDetector().analyzeRequest("GET", "/static/app.js?v=3", listOf("Host" to "cdn.x.com"), ByteArray(0), null)
    check(clean.isEmpty(), "petición inocua sin hallazgos (${clean.size})")
    // Envío tipo Sensors Data (SDK de analítica de PICOOC): data_list = base64(gzip(json))
    val events = """[{"distinct_id":"88231","type":"track","event":"weigh_done","properties":{"weight":72.5,"bmi":23.1,"${'$'}device_id":"a1b2c3d4e5f60718","${'$'}model":"Pixel 8","email":"mouad@example.com"}}]"""
    val gz = java.io.ByteArrayOutputStream().also { java.util.zip.GZIPOutputStream(it).use { g -> g.write(events.toByteArray()) } }.toByteArray()
    val saForm = "crc=12345&gzip=1&data_list=" + java.net.URLEncoder.encode(java.util.Base64.getEncoder().encodeToString(gz), "UTF-8")
    val sa = d.analyzeRequest("POST", "/sa?project=production", listOf("Content-Type" to "application/x-www-form-urlencoded"), saForm.toByteArray(), "application/x-www-form-urlencoded")
    sa.forEach { println("       · [SA ${it.confidence}] ${it.category.name} ${it.key} (${it.reason})") }
    check(sa.any { it.key.contains("weight") } && sa.any { it.key.contains("bmi") }, "SDK de analítica: peso e IMC dentro de base64+gzip")
    check(sa.any { it.category == PiiCategory.PROPIO }, "SDK de analítica: tu email dentro de base64+gzip")
    val stream = PiiDetector().analyzeStream("""PUB scale/upload {"weight":80.1,"bmi":24.0,"email":"a@b.es"}""".toByteArray())
    check(stream.any { it.key == "weight" } && stream.any { it.category == PiiCategory.CONTACTO }, "flujo TCP no-HTTP con JSON")
}

// ---------------------------------------------------------------- end-to-end

class FakeServer(val tls: SSLContext? = null) {
    val requests = AtomicInteger()
    val bodies = java.util.Collections.synchronizedList(ArrayList<String>())
    val server: ServerSocket = (tls?.serverSocketFactory?.createServerSocket(0, 50, InetAddress.getLoopbackAddress())
        ?: ServerSocket(0, 50, InetAddress.getLoopbackAddress()))
    val port get() = server.localPort
    init {
        thread(isDaemon = true) {
            while (true) {
                val s = try { server.accept() } catch (_: Exception) { break }
                thread(isDaemon = true) {
                    try {
                        val r = com.mouad.fdt.core.inspect.ByteReader(s.getInputStream())
                        while (true) {
                            val req = com.mouad.fdt.core.inspect.Http.readRequest(r) ?: break
                            requests.incrementAndGet()
                            bodies += String(req.body)
                            val body = "{\"ok\":true,\"n\":${requests.get()}}".toByteArray()
                            s.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${body.size}\r\n\r\n").toByteArray() + body)
                            s.getOutputStream().flush()
                        }
                    } catch (_: Exception) {} finally { s.close() }
                }
            }
        }
    }
}

fun newEngine(app: AppIdentity, ca: CertAuthority? = null): Triple<ProxyEngine, CaptureStore, ServerSocket> {
    val store = CaptureStore()
    val policy = Policy()
    val engine = ProxyEngine(store, policy, PiiDetector(listOf(UserCanary("email", "mouad@example.com"))), DnsCache(), { true }, { _, _, _ -> app }, ca)
    val front = ServerSocket(0, 50, InetAddress.getLoopbackAddress())
    return Triple(engine, store, front)
}

/** Simula el NAT: el cliente se conecta a "front" y el motor recibe el socket con el destino real. */
fun proxied(engine: ProxyEngine, front: ServerSocket, dstPort: Int): Socket {
    thread(isDaemon = true) {
        val s = front.accept()
        engine.handle(s, parseIp("127.0.0.1"), dstPort, s.port)
    }
    return Socket(InetAddress.getLoopbackAddress(), front.localPort).apply { soTimeout = 10_000 }
}

fun readResponses(s: Socket, count: Int): List<String> {
    val r = com.mouad.fdt.core.inspect.ByteReader(s.getInputStream())
    val out = ArrayList<String>()
    repeat(count) {
        val bo = ByteArrayOutputStream()
        com.mouad.fdt.core.inspect.Http.relayResponse(r, bo, "POST") ?: return out
        out += String(bo.toByteArray())
    }
    return out
}

val picooc = AppIdentity(10123, "com.picooc.international", "PICOOC")

fun testHttpEndToEnd() {
    println("Proxy HTTP extremo a extremo")
    val srv = FakeServer()
    val (engine, store, front) = newEngine(picooc)
    val c = proxied(engine, front, srv.port)
    val b1 = """{"weight":72.5,"bmi":23.1,"email":"mouad@example.com"}"""
    val gz = ByteArrayOutputStream().also { GZIPOutputStream(it).use { g -> g.write("""{"heartRate":64,"steps":10432}""".toByteArray()) } }.toByteArray()
    val chunked = "5\r\nuser=\r\n6\r\nmouad&\r\n10\r\npassword=hunter2\r\n0\r\n\r\n"
    val o = c.getOutputStream()
    o.write(("POST /api/v2/body HTTP/1.1\r\nHost: api.picooc.com\r\nContent-Type: application/json\r\nContent-Length: ${b1.length}\r\n\r\n$b1").toByteArray())
    o.write(("POST /api/v2/hr HTTP/1.1\r\nHost: api.picooc.com\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: ${gz.size}\r\n\r\n").toByteArray() + gz)
    o.flush()
    val first = readResponses(c, 2)
    // Expect: 100-continue + chunked
    o.write("POST /login HTTP/1.1\r\nHost: api.picooc.com\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n".toByteArray())
    o.flush()
    val cont = ByteArray(25); var got = 0
    while (got < 25) { val k = c.getInputStream().read(cont, got, 25 - got); if (k < 0) break; got += k }
    check(String(cont, 0, got).startsWith("HTTP/1.1 100 Continue"), "contesta 100 Continue antes del cuerpo")
    o.write(chunked.toByteArray()); o.flush()
    val third = readResponses(c, 1)
    c.close()
    Thread.sleep(400)
    check(first.size == 2 && first.all { it.contains("200 OK") } && third.size == 1, "las 3 respuestas llegan a la app (keep-alive)")
    check(srv.requests.get() == 3, "el servidor recibió 3 peticiones (${srv.requests.get()})")
    check(srv.bodies.getOrNull(2) == "user=mouad&password=hunter2", "el servidor recibe el cuerpo chunked intacto: ${srv.bodies.getOrNull(2)}")
    val ex = store.exchangesSnapshot()
    check(ex.size == 3 && ex.all { it.transport == Transport.HTTP }, "3 peticiones registradas como HTTP sin cifrar")
    check(ex[0].findings.any { it.key == "weight" } && ex[0].findings.any { it.category == PiiCategory.PROPIO }, "1ª: peso + tu email")
    check(ex[1].findings.any { it.key == "heartRate" } && ex[1].findings.any { it.key == "steps" }, "2ª (gzip): frecuencia cardiaca y pasos")
    check(ex[2].findings.any { it.key == "password" }, "3ª (chunked): contraseña")
    check(ex.all { it.status == 200 }, "estado de respuesta asociado a cada petición")
    val conn = store.connectionsSnapshot().single()
    check(conn.app.packageName == "com.picooc.international" && conn.host == "api.picooc.com" && conn.bytesUp.get() > 300 && conn.bytesDown.get() > 100,
        "conexión atribuida a PICOOC, host y bytes (${conn.bytesUp} / ${conn.bytesDown})")
    val har = HarExport.toHar(ex, includeValues = true)
    val parsed = MiniJson.parse(har) as Map<*, *>
    val entries = ((parsed["log"] as Map<*, *>)["entries"] as List<*>)
    check(entries.size == 3, "HAR exportado y válido (3 entradas)")
}

fun testStatusBeforeBodyEnds() {
    println("Estado de respuesta antes de que acabe el cuerpo")
    val ss = ServerSocket(0, 5, InetAddress.getLoopbackAddress())
    thread(isDaemon = true) {
        val s = ss.accept()
        val r = com.mouad.fdt.core.inspect.ByteReader(s.getInputStream())
        com.mouad.fdt.core.inspect.Http.readRequest(r)
        // Sin Content-Length ni chunked: el cuerpo dura "hasta cierre", y no cerramos todavía.
        s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok".toByteArray()); s.getOutputStream().flush()
        Thread.sleep(3000); s.close()
    }
    val (engine, store, front) = newEngine(picooc)
    val c = proxied(engine, front, ss.localPort)
    c.getOutputStream().write("POST /sa HTTP/1.1\r\nHost: sensor.picooc-int.com\r\nContent-Length: 2\r\n\r\n{}".toByteArray()); c.getOutputStream().flush()
    Thread.sleep(800)
    val ex = store.exchangesSnapshot().singleOrNull()
    check(ex != null && ex.status == 200, "el estado 200 se apunta en cuanto llegan las cabeceras (${ex?.status})")
    c.close()
}

fun testBlocking() {
    println("Bloqueo antes de reenviar")
    val srv = FakeServer()
    val (engine, store, front) = newEngine(picooc)
    engine.policy.appRules[picooc.packageName] = AppRule.BLOQUEAR_DATOS_EN_CLARO
    val c = proxied(engine, front, srv.port)
    c.getOutputStream().write("GET /ping HTTP/1.1\r\nHost: api.picooc.com\r\n\r\n".toByteArray())
    val ok = readResponses(c, 1)
    val b = """{"weight":80.4}"""
    c.getOutputStream().write("POST /up HTTP/1.1\r\nHost: api.picooc.com\r\nContent-Length: ${b.length}\r\n\r\n$b".toByteArray())
    val blocked = readResponses(c, 1)
    Thread.sleep(300)
    check(ok.single().contains("200"), "petición sin datos personales pasa")
    check(blocked.single().contains("403") && blocked.single().contains("Blocked by FDT"), "petición con peso -> 403 local")
    check(srv.requests.get() == 1 && srv.bodies.none { it.contains("80.4") }, "el servidor NUNCA recibió el peso (peticiones: ${srv.requests.get()})")
    check(store.exchangesSnapshot().last().blockedReason != null, "queda registrada como bloqueada")
    // bloquear toda la red
    val (e2, s2, f2) = newEngine(picooc)
    e2.policy.appRules[picooc.packageName] = AppRule.BLOQUEAR_TODO
    val c2 = proxied(e2, f2, srv.port)
    val n = runCatching { c2.getInputStream().read() }.getOrDefault(-2)
    Thread.sleep(200)
    check(n == -1 && s2.connectionsSnapshot().single().blockedReason != null, "BLOQUEAR_TODO corta la conexión sin conectar al servidor")
}

fun trustFor(cert: java.security.cert.X509Certificate): SSLContext {
    val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null); setCertificateEntry("ca", cert) }
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ks) }
    return SSLContext.getInstance("TLS").apply { init(null, tmf.trustManagers, null) }
}

fun testMitm() {
    println("HTTPS: MITM con la CA propia")
    // "Servidor real" con su propio certificado (de otra CA) para api.test.local
    val realCa = CertAuthority.create()
    val realServerCtx = realCa.serverContext("api.test.local")
    val srv = FakeServer(realServerCtx)
    val dir = java.nio.file.Files.createTempDirectory("fdtca").toFile()
    val ourCa = CertAuthority.loadOrCreate(dir)
    val again = CertAuthority.loadOrCreate(dir)
    check(again.caCert == ourCa.caCert, "la CA se guarda y se vuelve a cargar igual")
    check(ourCa.caPem.startsWith("-----BEGIN CERTIFICATE-----"), "exporta la CA en PEM (${ourCa.fingerprintSha256.take(23)}…)")
    val (engine, store, front) = newEngine(picooc, ourCa)
    engine.policy.mitmEnabled = true
    engine.upstreamSsl = trustFor(realCa.caCert).socketFactory // en Android: los del sistema

    fun clientCall(trust: java.security.cert.X509Certificate): String {
        val raw = proxied(engine, front, srv.port)
        val ssl = trustFor(trust).socketFactory.createSocket(raw, "api.test.local", 443, true) as SSLSocket
        ssl.sslParameters = ssl.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS"; applicationProtocols = arrayOf("h2", "http/1.1") }
        ssl.soTimeout = 10_000
        ssl.startHandshake()
        val b = """{"weight":72.5,"email":"mouad@example.com"}"""
        ssl.outputStream.write("POST /api/body HTTP/1.1\r\nHost: api.test.local\r\nContent-Type: application/json\r\nContent-Length: ${b.length}\r\n\r\n$b".toByteArray())
        ssl.outputStream.flush()
        val r = readResponses(ssl, 1)
        ssl.close()
        return r.firstOrNull() ?: ""
    }

    val resp = clientCall(ourCa.caCert) // la app confía en nuestra CA (CA en el sistema)
    Thread.sleep(300)
    check(resp.contains("200 OK") && resp.contains("\"ok\":true"), "la app recibe la respuesta real a través del MITM")
    val ex = store.exchangesSnapshot().lastOrNull()
    check(ex != null && ex.transport == Transport.HTTPS_DESCIFRADO && ex.url == "https://api.test.local/api/body", "petición HTTPS descifrada: ${ex?.url}")
    check(ex != null && ex.findings.any { it.key == "weight" } && ex.findings.any { it.category == PiiCategory.PROPIO }, "hallazgos dentro del HTTPS (peso + tu email)")
    check(store.connectionsSnapshot().last().sni == "api.test.local", "SNI registrado")

    // App que NO confía en nuestra CA (o pinning): falla el 1er intento y luego pasa sin descifrar.
    val fail = runCatching { clientCall(realCa.caCert) }
    Thread.sleep(300)
    check(fail.isFailure, "1er intento: la app rechaza nuestro certificado")
    check(store.connectionsSnapshot().last().transport == Transport.HTTPS_NO_DESCIFRABLE, "queda marcado como 'no descifrable'")
    val second = clientCall(realCa.caCert)
    Thread.sleep(300)
    check(second.contains("200 OK"), "2º intento: pasa sin descifrar y funciona")
    check(store.connectionsSnapshot().last().transport == Transport.HTTPS_METADATOS, "2º intento registrado con metadatos (SNI, bytes)")

    // Un servidor con certificado falso NO se acepta (no se relaja la seguridad hacia fuera)
    val evil = FakeServer(CertAuthority.create().serverContext("api.test.local"))
    val (e3, s3, f3) = newEngine(picooc, ourCa)
    e3.policy.mitmEnabled = true
    e3.upstreamSsl = trustFor(realCa.caCert).socketFactory
    val raw = proxied(e3, f3, evil.port)
    val r = runCatching {
        val ssl = trustFor(ourCa.caCert).socketFactory.createSocket(raw, "api.test.local", 443, true) as SSLSocket
        ssl.soTimeout = 5000; ssl.startHandshake()
        ssl.outputStream.write("GET / HTTP/1.1\r\nHost: api.test.local\r\n\r\n".toByteArray()); ssl.outputStream.flush()
        ssl.inputStream.read()
    }
    Thread.sleep(300)
    check((r.getOrNull() ?: -1) == -1 && evil.requests.get() == 0 && s3.connectionsSnapshot().last().note?.contains("invalid certificate") == true,
        "servidor con certificado inválido -> se corta, no se le envía nada")
}

fun testRawTcp() {
    println("TCP en claro no-HTTP")
    val echo = ServerSocket(0, 5, InetAddress.getLoopbackAddress())
    thread(isDaemon = true) { val s = echo.accept(); s.getInputStream().copyTo(s.getOutputStream()); s.close() }
    val (engine, store, front) = newEngine(picooc)
    val c = proxied(engine, front, echo.localPort)
    val msg = """SCALE1 {"weight":71.9,"fat":17.5,"mac":"C8:47:8C:00:11:22"}"""
    c.getOutputStream().write(msg.toByteArray()); c.shutdownOutput()
    val back = String(c.getInputStream().readBytes())
    Thread.sleep(300)
    check(back == msg, "los datos llegan intactos (eco)")
    val conn = store.connectionsSnapshot().single()
    val sf = store.streamFindingsSnapshot()[conn.id].orEmpty()
    check(conn.transport == Transport.TCP_EN_CLARO && sf.any { it.key == "weight" } && sf.any { it.category == PiiCategory.DISPOSITIVO }, "detecta peso y MAC en el flujo (${sf.size})")
}

/** Pruebas del motor (JVM pura, sin emulador): `./gradlew test` */
class CoreEngineTest {
    @org.junit.Test
    fun motorCompleto() {
        failures = 0
        testNat(); testDns(); testTlsHello(); testDetector(); testHttpEndToEnd(); testStatusBeforeBodyEnds(); testBlocking(); testMitm(); testRawTcp()
        org.junit.Assert.assertTrue("Hay $failures comprobaciones fallidas (ver salida estándar)", failures == 0)
    }
}
