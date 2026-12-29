package com.mouad.fdt.core.net

import com.mouad.fdt.core.model.ConnectionRecord
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

/**
 * Bucle que lee paquetes IP de la interfaz TUN:
 *  - TCP  -> se reescribe con [TcpNat] hacia el proxy local y se devuelve a la TUN.
 *  - UDP 53 (DNS) -> se reenvía al DNS real, se apuntan los nombres y se quitan respuestas IPv6.
 *  - UDP 443 (QUIC) -> se descarta, para que la app use TCP/TLS (que sí podemos inspeccionar).
 *  - Otro UDP -> se reenvía con un DatagramSocket protegido.
 *  - IPv6 -> se descarta (el DNS ya no devuelve AAAA, así que las apps usan IPv4).
 */
class TunEngine(
    private val tunIn: InputStream,
    private val tunOut: OutputStream,
    private val tunIp: Int,
    private val fakeDnsIp: Int,
    @Volatile var upstreamDns: List<InetAddress>,
    private val nat: TcpNat,
    private val dnsCache: DnsCache,
    private val protectUdp: (DatagramSocket) -> Boolean,
    private val onUdpFlow: (srcPort: Int, dstIp: Int, dstPort: Int) -> ConnectionRecord? = { _, _, _ -> null },
    @Volatile var blockQuic: Boolean = true,
) {
    @Volatile private var running = true
    private val udpPool = Executors.newCachedThreadPool { r -> Thread(r, "fdt-udp").apply { isDaemon = true } }
    private val flows = ConcurrentHashMap<String, UdpFlow>()
    val packetsIn = AtomicLong()
    val dnsQueries = AtomicLong()
    val droppedV6 = AtomicLong()

    fun run() {
        val buf = ByteArray(65535)
        var lastSweep = System.currentTimeMillis()
        while (running) {
            val n = try { tunIn.read(buf) } catch (e: IOException) { if (running) continue else break }
            if (n <= 0) { if (n < 0) break; continue }
            packetsIn.incrementAndGet()
            try {
                handle(buf, n)
            } catch (_: Exception) {
                // paquete raro: lo ignoramos, nunca tumbamos el bucle
            }
            val now = System.currentTimeMillis()
            if (now - lastSweep > 30_000) { nat.sweep(now); sweepFlows(now); lastSweep = now }
        }
    }

    private fun handle(buf: ByteArray, n: Int) {
        val version = (buf[0].toInt() ushr 4) and 0xf
        if (version == 6) { droppedV6.incrementAndGet(); return }
        val p = Ipv4Packet(buf, n)
        if (!p.isSane() || p.isFragment) return
        when (p.protocol) {
            PROTO_TCP -> if (p.dstIp == fakeDnsIp && p.dstPort != 53) {
                // DNS-over-TLS (853) al DNS falso: rechazo inmediato para que Android use DNS normal.
                if ((p.tcpFlags and TCP_RST) == 0) {
                    val ack = p.tcpSeq + p.tcpPayloadLength + (if ((p.tcpFlags and (TCP_SYN or TCP_FIN)) != 0) 1 else 0)
                    val rst = Ipv4Packet.buildTcp(p.dstIp, p.dstPort, tunIp, p.srcPort, 0, ack, TCP_RST or TCP_ACK)
                    write(rst, 0, rst.size)
                }
            } else when (val r = nat.process(p)) {
                TcpNat.Result.Forward -> write(buf, 0, p.totalLength)
                is TcpNat.Result.Drop -> r.reply?.let { write(it, 0, it.size) }
            }
            PROTO_UDP -> {
                val dstPort = p.dstPort
                if (dstPort == 443 && blockQuic) return
                val payload = buf.copyOfRange(p.udpPayloadOffset, p.udpPayloadOffset + p.udpPayloadLength)
                val srcPort = p.srcPort
                val dstIp = p.dstIp
                if (dstPort == 53) udpPool.execute { dns(srcPort, dstIp, payload) }
                else udp(srcPort, dstIp, dstPort, payload)
            }
            else -> {} // ICMP etc.: descartado
        }
    }

    private fun write(b: ByteArray, off: Int, len: Int) {
        synchronized(tunOut) { tunOut.write(b, off, len) }
    }

    // ------------------------------------------------------------------ DNS

    private fun dns(srcPort: Int, dstIp: Int, query: ByteArray) {
        dnsQueries.incrementAndGet()
        val q = Dns.parseQuestion(query, 0, query.size)
        if (q != null && (q.type == Dns.TYPE_AAAA || q.type == Dns.TYPE_HTTPS)) {
            val r = Dns.emptyAnswer(query, 0, q)
            write(Ipv4Packet.buildUdp(dstIp, 53, tunIp, srcPort, r), 0, 28 + r.size)
            return
        }
        val servers = if (dstIp == fakeDnsIp) upstreamDns else listOf(intToInet(dstIp))
        for (server in servers.ifEmpty { listOf(InetAddress.getByName("1.1.1.1")) }) {
            try {
                DatagramSocket().use { s ->
                    if (!protectUdp(s)) return
                    s.soTimeout = 4000
                    s.send(DatagramPacket(query, query.size, InetSocketAddress(server, 53)))
                    val rb = ByteArray(4096)
                    val rp = DatagramPacket(rb, rb.size)
                    s.receive(rp)
                    Dns.parseAnswerA(rb, 0, rp.length)?.let { (name, ips) -> ips.forEach { dnsCache.put(it, name) } }
                    write(Ipv4Packet.buildUdp(dstIp, 53, tunIp, srcPort, rb, 0, rp.length), 0, 28 + rp.length)
                }
                return
            } catch (_: SocketTimeoutException) {
                // probar el siguiente servidor
            } catch (_: IOException) {
            }
        }
    }

    // ------------------------------------------------------------------ UDP genérico

    private inner class UdpFlow(val srcPort: Int, val dstIp: Int, val dstPort: Int, val socket: DatagramSocket, val record: ConnectionRecord?) {
        @Volatile var lastActive = System.currentTimeMillis()
        fun receiveLoop() {
            val b = ByteArray(65507)
            try {
                socket.soTimeout = 15_000
                while (running && !socket.isClosed) {
                    val dp = DatagramPacket(b, b.size)
                    try { socket.receive(dp) } catch (_: SocketTimeoutException) {
                        if (System.currentTimeMillis() - lastActive > 60_000) break else continue
                    }
                    lastActive = System.currentTimeMillis()
                    record?.bytesDown?.addAndGet(dp.length.toLong())
                    val pkt = Ipv4Packet.buildUdp(dstIp, dstPort, tunIp, srcPort, b, 0, dp.length)
                    write(pkt, 0, pkt.size)
                }
            } catch (_: IOException) {
            } finally {
                socket.close()
                flows.remove(key(srcPort, dstIp, dstPort))
                record?.endedAt = System.currentTimeMillis()
            }
        }
    }

    private fun key(sp: Int, ip: Int, dp: Int) = "$sp|$ip|$dp"

    private fun udp(srcPort: Int, dstIp: Int, dstPort: Int, payload: ByteArray) {
        val k = key(srcPort, dstIp, dstPort)
        var f = flows[k]
        if (f == null) {
            if (flows.size > 512) return
            val s = DatagramSocket()
            if (!protectUdp(s)) { s.close(); return }
            s.connect(InetSocketAddress(intToInet(dstIp), dstPort))
            f = UdpFlow(srcPort, dstIp, dstPort, s, runCatching { onUdpFlow(srcPort, dstIp, dstPort) }.getOrNull())
            flows[k] = f
            val flow = f
            udpPool.execute { flow.receiveLoop() }
        }
        f.lastActive = System.currentTimeMillis()
        f.record?.bytesUp?.addAndGet(payload.size.toLong())
        try { f.socket.send(DatagramPacket(payload, payload.size)) } catch (_: IOException) {}
    }

    private fun sweepFlows(now: Long) {
        flows.values.filter { now - it.lastActive > 120_000 }.forEach { it.socket.close() }
    }

    fun stop() {
        running = false
        flows.values.forEach { it.socket.close() }
        udpPool.shutdownNow()
    }
}
