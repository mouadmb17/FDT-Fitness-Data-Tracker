package com.mouad.fdt.core.inspect

/** Extrae SNI y ALPN de un ClientHello TLS sin descifrar nada. */
object TlsHello {
    class Info(val sni: String?, val alpn: List<String>, val version: String)

    fun looksLikeTls(b: ByteArray, len: Int): Boolean =
        len >= 3 && b[0].toInt() == 0x16 && b[1].toInt() == 0x03 && (b[2].toInt() and 0xff) <= 0x04

    /** Bytes totales del primer registro TLS (cabecera de 5 + longitud), o -1 si aún no se sabe. */
    fun firstRecordLength(b: ByteArray, len: Int): Int =
        if (len < 5) -1 else 5 + (((b[3].toInt() and 0xff) shl 8) or (b[4].toInt() and 0xff))

    fun parse(b: ByteArray, len: Int): Info? {
        try {
            if (!looksLikeTls(b, len)) return null
            var p = 5
            if ((b[p].toInt() and 0xff) != 0x01) return null // client_hello
            val hsLen = u24(b, p + 1)
            p += 4
            val end = minOf(len, p + hsLen)
            val legacy = u16(b, p); p += 2
            p += 32 // random
            val sid = b[p].toInt() and 0xff; p += 1 + sid
            val cs = u16(b, p); p += 2 + cs
            val cm = b[p].toInt() and 0xff; p += 1 + cm
            if (p + 2 > end) return Info(null, emptyList(), ver(legacy))
            val extEnd = minOf(end, p + 2 + u16(b, p)); p += 2
            var sni: String? = null
            val alpn = ArrayList<String>()
            var tls13 = false
            while (p + 4 <= extEnd) {
                val type = u16(b, p); val l = u16(b, p + 2); p += 4
                if (p + l > extEnd) break
                when (type) {
                    0x0000 -> { // server_name
                        var q = p + 2
                        val listEnd = p + l
                        while (q + 3 <= listEnd) {
                            val nt = b[q].toInt() and 0xff; val nl = u16(b, q + 1); q += 3
                            if (nt == 0 && q + nl <= listEnd) sni = String(b, q, nl, Charsets.US_ASCII).lowercase()
                            q += nl
                        }
                    }
                    0x0010 -> { // ALPN
                        var q = p + 2
                        while (q < p + l) { val n = b[q].toInt() and 0xff; alpn += String(b, q + 1, n, Charsets.US_ASCII); q += 1 + n }
                    }
                    0x002b -> { // supported_versions
                        var q = p + 1
                        while (q + 1 < p + l) { if (u16(b, q) == 0x0304) tls13 = true; q += 2 }
                    }
                }
                p += l
            }
            return Info(sni, alpn, if (tls13) "TLS 1.3" else ver(legacy))
        } catch (_: IndexOutOfBoundsException) {
            return null
        }
    }

    private fun ver(v: Int) = when (v) { 0x0301 -> "TLS 1.0"; 0x0302 -> "TLS 1.1"; 0x0303 -> "TLS 1.2"; else -> "TLS ?" }
    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xff) shl 8) or (b[o + 1].toInt() and 0xff)
    private fun u24(b: ByteArray, o: Int) = ((b[o].toInt() and 0xff) shl 16) or u16(b, o + 1)
}
