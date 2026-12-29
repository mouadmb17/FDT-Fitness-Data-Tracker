package com.mouad.fdt.core.net

import java.util.concurrent.ConcurrentHashMap

/**
 * Una conexión TCP de una app, vista desde la interfaz TUN.
 *  app (tunIp:clientPort)  ->  destino real (remoteIp:remotePort)
 */
class NatSession(val clientPort: Int, val remoteIp: Int, val remotePort: Int) {
    @Volatile var lastSeen: Long = System.currentTimeMillis()
    @Volatile var closing: Boolean = false
}

/**
 * "NAT" que redirige todo el TCP que sale por la TUN hacia un ServerSocket local
 * (el proxy), dejando que el propio kernel de Android haga de pila TCP.
 *
 * Ida  (app -> TUN):   tunIp:cp -> R:rp            se reescribe a  R:cp -> tunIp:proxyPort
 * Vuelta (proxy -> TUN): tunIp:proxyPort -> R:cp    se reescribe a  R:rp -> tunIp:cp
 *
 * Así el proxy ve una conexión entrante desde R:cp, y con (R, cp) recupera el destino
 * original (R:rp) en [lookup].
 */
class TcpNat(private val tunIp: Int, @Volatile var proxyPort: Int) {
    private val sessions = ConcurrentHashMap<Long, NatSession>()

    private fun key(ip: Int, port: Int): Long = ((ip.toLong() and 0xffffffffL) shl 16) or port.toLong()

    sealed class Result {
        /** El paquete fue reescrito en su buffer: escribirlo de nuevo en la TUN. */
        object Forward : Result()
        /** Descartar y, si no es null, escribir este paquete (RST) en la TUN. */
        class Drop(val reply: ByteArray?) : Result()
    }

    fun process(p: Ipv4Packet): Result {
        if (p.srcIp != tunIp) return Result.Drop(null)
        val flags = p.tcpFlags
        if (p.srcPort == proxyPort) {
            // Respuesta del proxy hacia la app.
            val s = sessions[key(p.dstIp, p.dstPort)] ?: return Result.Drop(null)
            p.srcIp = s.remoteIp
            p.srcPort = s.remotePort
            p.dstIp = tunIp
            touch(s, flags)
        } else {
            val k = key(p.dstIp, p.srcPort)
            var s = sessions[k]
            val isSyn = (flags and TCP_SYN) != 0 && (flags and TCP_ACK) == 0
            if (s == null || (isSyn && s.remotePort != p.dstPort) || (isSyn && s.closing)) {
                if (!isSyn) {
                    // Segmento de una conexión que ya no conocemos: RST para que la app reconecte.
                    if ((flags and TCP_RST) != 0) return Result.Drop(null)
                    val ack = p.tcpSeq + p.tcpPayloadLength + (if ((flags and TCP_FIN) != 0) 1 else 0)
                    return Result.Drop(
                        Ipv4Packet.buildTcp(p.dstIp, p.dstPort, tunIp, p.srcPort, p.tcpAck, ack, TCP_RST or TCP_ACK)
                    )
                }
                s = NatSession(p.srcPort, p.dstIp, p.dstPort)
                sessions[k] = s
            }
            p.srcIp = p.dstIp
            p.dstIp = tunIp
            p.dstPort = proxyPort
            touch(s, flags)
        }
        p.updateChecksums()
        return Result.Forward
    }

    private fun touch(s: NatSession, flags: Int) {
        s.lastSeen = System.currentTimeMillis()
        if ((flags and (TCP_FIN or TCP_RST)) != 0) s.closing = true
    }

    fun lookup(remoteIp: Int, clientPort: Int): NatSession? = sessions[key(remoteIp, clientPort)]

    /** Borra sesiones viejas. Llamar cada ~30 s. */
    fun sweep(now: Long = System.currentTimeMillis()) {
        val it = sessions.entries.iterator()
        while (it.hasNext()) {
            val s = it.next().value
            val limit = if (s.closing) 60_000L else 15 * 60_000L
            if (now - s.lastSeen > limit) it.remove()
        }
    }

    fun size() = sessions.size
    fun clear() = sessions.clear()
}
