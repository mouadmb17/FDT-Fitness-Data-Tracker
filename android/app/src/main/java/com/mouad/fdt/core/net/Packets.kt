package com.mouad.fdt.core.net

import java.net.InetAddress
import java.util.concurrent.atomic.AtomicInteger

const val PROTO_TCP = 6
const val PROTO_UDP = 17

const val TCP_FIN = 0x01
const val TCP_SYN = 0x02
const val TCP_RST = 0x04
const val TCP_PSH = 0x08
const val TCP_ACK = 0x10

object Checksum {
    fun sum(buf: ByteArray, off: Int, len: Int, initial: Long = 0L): Long {
        var s = initial
        var i = off
        val end = off + len
        while (i + 1 < end) {
            s += (((buf[i].toInt() and 0xff) shl 8) or (buf[i + 1].toInt() and 0xff)).toLong()
            i += 2
        }
        if (i < end) s += ((buf[i].toInt() and 0xff) shl 8).toLong()
        return s
    }

    fun finish(s0: Long): Int {
        var s = s0
        while ((s ushr 16) != 0L) s = (s and 0xffff) + (s ushr 16)
        return (s.inv() and 0xffff).toInt()
    }
}

fun ipToInt(a: InetAddress): Int {
    val b = a.address
    require(b.size == 4) { "solo IPv4" }
    return ((b[0].toInt() and 0xff) shl 24) or ((b[1].toInt() and 0xff) shl 16) or
        ((b[2].toInt() and 0xff) shl 8) or (b[3].toInt() and 0xff)
}

fun intToInet(ip: Int): InetAddress = InetAddress.getByAddress(
    byteArrayOf((ip ushr 24).toByte(), (ip ushr 16).toByte(), (ip ushr 8).toByte(), ip.toByte())
)

fun ipToString(ip: Int): String =
    "${(ip ushr 24) and 0xff}.${(ip ushr 16) and 0xff}.${(ip ushr 8) and 0xff}.${ip and 0xff}"

fun parseIp(s: String): Int {
    val p = s.trim().split('.')
    require(p.size == 4) { "IP inválida: $s" }
    return p.fold(0) { acc, x -> (acc shl 8) or (x.toInt() and 0xff) }
}

/**
 * Vista mutable sobre un paquete IPv4 (con cabecera TCP o UDP) dentro de un buffer.
 * Los setters escriben directamente en el buffer; tras modificar, llamar a [updateChecksums].
 */
class Ipv4Packet(val buf: ByteArray, val length: Int) {
    val version: Int get() = (buf[0].toInt() ushr 4) and 0xf
    val ihl: Int get() = (buf[0].toInt() and 0xf) * 4
    val totalLength: Int get() = u16(2)
    val protocol: Int get() = buf[9].toInt() and 0xff
    val isFragment: Boolean get() = (u16(6) and 0x3fff) != 0 // MF o offset != 0

    var srcIp: Int
        get() = i32(12)
        set(v) = p32(12, v)
    var dstIp: Int
        get() = i32(16)
        set(v) = p32(16, v)

    val payloadOffset: Int get() = ihl
    val payloadLength: Int get() = totalLength - ihl

    /** Válido para TCP y UDP (los puertos están en la misma posición). */
    var srcPort: Int
        get() = u16(ihl)
        set(v) = p16(ihl, v)
    var dstPort: Int
        get() = u16(ihl + 2)
        set(v) = p16(ihl + 2, v)

    // --- TCP ---
    val tcpSeq: Long get() = i32(ihl + 4).toLong() and 0xffffffffL
    val tcpAck: Long get() = i32(ihl + 8).toLong() and 0xffffffffL
    val tcpHeaderLength: Int get() = ((buf[ihl + 12].toInt() ushr 4) and 0xf) * 4
    val tcpFlags: Int get() = buf[ihl + 13].toInt() and 0xff
    val tcpPayloadLength: Int get() = payloadLength - tcpHeaderLength

    // --- UDP ---
    val udpPayloadOffset: Int get() = ihl + 8
    val udpPayloadLength: Int get() = u16(ihl + 4) - 8

    /** Comprueba que las cabeceras caben en lo leído antes de tocar nada. */
    fun isSane(): Boolean {
        if (length < 20 || version != 4) return false
        if (ihl < 20 || totalLength > length || totalLength < ihl) return false
        return when (protocol) {
            PROTO_TCP -> payloadLength >= 20 && tcpHeaderLength in 20..payloadLength
            PROTO_UDP -> payloadLength >= 8 && u16(ihl + 4) in 8..payloadLength
            else -> true
        }
    }

    fun updateChecksums() {
        p16(10, 0)
        p16(10, Checksum.finish(Checksum.sum(buf, 0, ihl)))
        val len = payloadLength
        val csOff = when (protocol) {
            PROTO_TCP -> ihl + 16
            PROTO_UDP -> ihl + 6
            else -> return
        }
        p16(csOff, 0)
        var s = Checksum.sum(buf, 12, 8) // IP origen + destino (pseudo-cabecera)
        s += (protocol + len).toLong()
        s = Checksum.sum(buf, ihl, len, s)
        var c = Checksum.finish(s)
        if (protocol == PROTO_UDP && c == 0) c = 0xffff
        p16(csOff, c)
    }

    fun u16(o: Int) = ((buf[o].toInt() and 0xff) shl 8) or (buf[o + 1].toInt() and 0xff)
    fun p16(o: Int, v: Int) { buf[o] = (v ushr 8).toByte(); buf[o + 1] = v.toByte() }
    fun i32(o: Int) = (u16(o) shl 16) or u16(o + 2)
    fun p32(o: Int, v: Int) { p16(o, v ushr 16); p16(o + 2, v) }

    companion object {
        private val ipId = AtomicInteger(1)

        /** Construye un datagrama IPv4+UDP completo con checksums. */
        fun buildUdp(srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int, payload: ByteArray, off: Int = 0, len: Int = payload.size): ByteArray {
            val total = 28 + len
            val b = ByteArray(total)
            val p = Ipv4Packet(b, total)
            b[0] = 0x45
            p.p16(2, total)
            p.p16(4, ipId.incrementAndGet() and 0xffff)
            p.p16(6, 0x4000) // DF
            b[8] = 64
            b[9] = PROTO_UDP.toByte()
            p.srcIp = srcIp; p.dstIp = dstIp
            p.p16(20, srcPort); p.p16(22, dstPort); p.p16(24, 8 + len)
            System.arraycopy(payload, off, b, 28, len)
            p.updateChecksums()
            return b
        }

        /** Construye un segmento TCP sin datos (por ejemplo RST). */
        fun buildTcp(srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int, seq: Long, ack: Long, flags: Int): ByteArray {
            val total = 40
            val b = ByteArray(total)
            val p = Ipv4Packet(b, total)
            b[0] = 0x45
            p.p16(2, total)
            p.p16(4, ipId.incrementAndGet() and 0xffff)
            p.p16(6, 0x4000)
            b[8] = 64
            b[9] = PROTO_TCP.toByte()
            p.srcIp = srcIp; p.dstIp = dstIp
            p.p16(20, srcPort); p.p16(22, dstPort)
            p.p32(24, seq.toInt()); p.p32(28, ack.toInt())
            b[32] = 0x50 // 20 bytes de cabecera
            b[33] = flags.toByte()
            p.p16(34, 0) // ventana 0 (es un RST)
            p.updateChecksums()
            return b
        }
    }
}
