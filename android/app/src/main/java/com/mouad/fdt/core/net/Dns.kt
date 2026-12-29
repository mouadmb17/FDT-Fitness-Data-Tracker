package com.mouad.fdt.core.net

import java.util.concurrent.ConcurrentHashMap

/** Lo mínimo de DNS (RFC 1035) para registrar nombres y quitar respuestas IPv6. */
object Dns {
    const val TYPE_A = 1
    const val TYPE_AAAA = 28
    const val TYPE_HTTPS = 65

    class Question(val id: Int, val name: String, val type: Int, val questionEnd: Int)

    fun parseQuestion(b: ByteArray, off: Int, len: Int): Question? {
        if (len < 12) return null
        val qd = u16(b, off + 4)
        if (qd < 1) return null
        val (name, next) = readName(b, off, len, off + 12) ?: return null
        if (next + 4 > off + len) return null
        return Question(u16(b, off), name, u16(b, next), next + 4 - off)
    }

    /**
     * Respuesta vacía (NOERROR, 0 respuestas) a una consulta. Se usa para AAAA/HTTPS:
     * así las apps solo usan IPv4, que es lo que el motor intercepta.
     */
    fun emptyAnswer(query: ByteArray, off: Int, q: Question): ByteArray {
        val r = query.copyOfRange(off, off + q.questionEnd)
        r[2] = (0x80 or (r[2].toInt() and 0x01) /* RD */).toByte() // QR=1, opcode 0, RD copiado
        r[3] = 0x80.toByte() // RA=1, RCODE=0
        r[4] = 0; r[5] = 1   // QDCOUNT=1
        for (i in 6..11) r[i] = 0
        return r
    }

    /** Devuelve las direcciones A de una respuesta. */
    fun parseAnswerA(b: ByteArray, off: Int, len: Int): Pair<String, List<Int>>? {
        val q = parseQuestion(b, off, len) ?: return null
        val an = u16(b, off + 6)
        var p = off + q.questionEnd
        val end = off + len
        val ips = ArrayList<Int>()
        repeat(an) {
            val n = readName(b, off, len, p) ?: return q.name to ips
            p = n.second
            if (p + 10 > end) return q.name to ips
            val type = u16(b, p)
            val rdlen = u16(b, p + 8)
            p += 10
            if (p + rdlen > end) return q.name to ips
            if (type == TYPE_A && rdlen == 4) {
                ips += ((b[p].toInt() and 0xff) shl 24) or ((b[p + 1].toInt() and 0xff) shl 16) or
                    ((b[p + 2].toInt() and 0xff) shl 8) or (b[p + 3].toInt() and 0xff)
            }
            p += rdlen
        }
        return q.name to ips
    }

    private fun readName(b: ByteArray, msgOff: Int, msgLen: Int, start: Int): Pair<String, Int>? {
        val sb = StringBuilder()
        var p = start
        var next = -1
        var jumps = 0
        val end = msgOff + msgLen
        while (true) {
            if (p >= end) return null
            val l = b[p].toInt() and 0xff
            when {
                l == 0 -> { if (next < 0) next = p + 1; break }
                (l and 0xc0) == 0xc0 -> {
                    if (p + 1 >= end || ++jumps > 20) return null
                    if (next < 0) next = p + 2
                    p = msgOff + (((l and 0x3f) shl 8) or (b[p + 1].toInt() and 0xff))
                }
                else -> {
                    if (p + 1 + l > end) return null
                    if (sb.isNotEmpty()) sb.append('.')
                    for (i in 1..l) sb.append((b[p + i].toInt() and 0xff).toChar())
                    p += 1 + l
                }
            }
        }
        return sb.toString().lowercase() to next
    }

    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xff) shl 8) or (b[o + 1].toInt() and 0xff)
}

/** IP -> último nombre DNS resuelto. Sirve para dar nombre a conexiones sin SNI. */
class DnsCache(private val max: Int = 4096) {
    private val map = ConcurrentHashMap<Int, String>()
    fun put(ip: Int, name: String) {
        if (map.size > max) map.clear()
        map[ip] = name
    }
    fun get(ip: Int): String? = map[ip]
}
