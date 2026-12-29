import com.mouad.fdt.core.inspect.*
import com.mouad.fdt.core.model.AppIdentity
import com.mouad.fdt.core.net.*
import com.mouad.fdt.core.policy.Policy
import com.mouad.fdt.core.proxy.ProxyEngine
import com.mouad.fdt.core.proxy.ProxyServer
import com.mouad.fdt.core.store.CaptureStore
import com.mouad.fdt.core.tls.CertAuthority
import java.io.*
import java.net.*
import java.security.KeyStore
import javax.net.ssl.*
import kotlin.concurrent.thread

class FramedIn(private val d: DataInputStream) : InputStream() {
    override fun read(): Int = throw UnsupportedOperationException()
    override fun read(b: ByteArray, off: Int, len: Int): Int { val n = d.readUnsignedShort(); d.readFully(b, off, n); return n }
}
class FramedOut(private val o: OutputStream) : OutputStream() {
    override fun write(b: Int) = throw UnsupportedOperationException()
    override fun write(b: ByteArray, off: Int, len: Int) { synchronized(this) { o.write(len ushr 8); o.write(len and 0xff); o.write(b, off, len); o.flush() } }
}

fun httpServer(ss: ServerSocket) = thread(isDaemon = true) {
    while (true) {
        val s = ss.accept()
        thread(isDaemon = true) {
            try {
                val r = ByteReader(s.getInputStream())
                while (true) {
                    val req = Http.readRequest(r) ?: break
                    val body = if (req.target == "/big") ByteArray(1_000_000) { ('a' + it % 26).code.toByte() } else "{\"ok\":true,\"path\":\"${req.target}\"}".toByteArray()
                    s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: ${body.size}\r\n\r\n".toByteArray() + body); s.getOutputStream().flush()
                }
            } catch (_: Exception) {} finally { s.close() }
        }
    }
}

fun main() {
    val pktOut = FileOutputStream(FileDescriptor.out)
    System.setOut(System.err)
    val tunIp = parseIp("10.120.0.1")
    val store = CaptureStore()
    val policy = Policy().apply { blockedHosts = setOf("tracker.example"); mitmEnabled = true }
    val ca = CertAuthority.create()
    File("/tmp/fdt_ca.pem").writeText(ca.caPem)
    val realCa = CertAuthority.create()
    val engine = ProxyEngine(store, policy, PiiDetector(), DnsCache(), { true }, { _, _, _ -> AppIdentity(10123, "com.picooc.international", "PICOOC") }, ca)
    val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null); setCertificateEntry("r", realCa.caCert) }
    engine.upstreamSsl = SSLContext.getInstance("TLS").apply { init(null, TrustManagerFactory.getInstance("PKIX").apply { init(ks) }.trustManagers, null) }.socketFactory
    val http = ServerSocket(0, 50, InetAddress.getLoopbackAddress()); httpServer(http)
    val tls = realCa.serverContext("api.test.local").serverSocketFactory.createServerSocket(0, 50, InetAddress.getLoopbackAddress()) as ServerSocket; httpServer(tls)
    engine.dialer = { _, port -> InetSocketAddress(InetAddress.getLoopbackAddress(), if (port == 443) tls.localPort else http.localPort) }
    val nat = TcpNat(tunIp, 0)
    val server = ProxyServer(InetAddress.getByName("10.120.0.1"), nat, engine)
    nat.proxyPort = server.port
    server.start()
    val tun = TunEngine(FramedIn(DataInputStream(BufferedInputStream(System.`in`))), FramedOut(BufferedOutputStream(pktOut)), tunIp, parseIp("10.120.0.2"), emptyList(), nat, DnsCache(), { true })
    thread(isDaemon = true) { tun.run() }
    System.err.println("READY proxyPort=${server.port}")
    while (!File("/tmp/fdt_dump").exists()) Thread.sleep(100)
    Thread.sleep(500)
    for (c in store.connectionsSnapshot()) System.err.println("CONN ${c.dstIp}:${c.dstPort} ${c.transport} host=${c.host} sni=${c.sni} up=${c.bytesUp} down=${c.bytesDown} blocked=${c.blockedReason} note=${c.note}")
    for (e in store.exchangesSnapshot()) System.err.println("EX ${e.method} ${e.url} ${e.transport} status=${e.status} findings=${e.findings.map { it.category.name + ":" + it.key }} blocked=${e.blockedReason}")
    System.err.println("STATS packets=${tun.packetsIn} dns=${tun.dnsQueries} nat=${nat.size()}")
    System.exit(0)
}
