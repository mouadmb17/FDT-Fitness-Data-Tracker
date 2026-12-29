package com.mouad.fdt.core.inspect

/**
 * Parser JSON pequeño y tolerante (sin dependencias), para poder recorrer cuerpos de
 * peticiones en el móvil y en las pruebas de JVM. Devuelve Map/List/String/Number/Boolean/null,
 * o lanza [IllegalArgumentException] si el texto no es JSON.
 */
object MiniJson {
    fun parse(s: String): Any? {
        val p = P(s)
        p.ws()
        val v = p.value(0)
        p.ws()
        require(p.i == s.length) { "basura al final" }
        return v
    }

    fun parseOrNull(s: String): Any? = try { parse(s) } catch (_: Exception) { null }

    fun quote(s: String): String {
        val sb = StringBuilder(s.length + 2).append('"')
        for (c in s) when {
            c == '"' -> sb.append("\\\"")
            c == '\\' -> sb.append("\\\\")
            c == '\n' -> sb.append("\\n")
            c == '\r' -> sb.append("\\r")
            c == '\t' -> sb.append("\\t")
            c < ' ' -> sb.append(String.format("\\u%04x", c.code))
            else -> sb.append(c)
        }
        return sb.append('"').toString()
    }

    private class P(val s: String) {
        var i = 0
        fun ws() { while (i < s.length && s[i].isWhitespace()) i++ }
        fun value(depth: Int): Any? {
            require(depth < 64) { "demasiado anidado" }
            require(i < s.length) { "fin inesperado" }
            return when (val c = s[i]) {
                '{' -> obj(depth)
                '[' -> arr(depth)
                '"' -> str()
                't' -> lit("true", true)
                'f' -> lit("false", false)
                'n' -> lit("null", null)
                else -> if (c == '-' || c.isDigit()) num() else throw IllegalArgumentException("carácter $c")
            }
        }
        fun lit(w: String, v: Any?): Any? {
            require(s.startsWith(w, i)) { "literal" }
            i += w.length
            return v
        }
        fun num(): Number {
            val st = i
            if (s[i] == '-') i++
            while (i < s.length && (s[i].isDigit() || s[i] in ".eE+-")) i++
            val t = s.substring(st, i)
            return if (t.any { it == '.' || it == 'e' || it == 'E' }) t.toDouble() else (t.toLongOrNull() ?: t.toDouble())
        }
        fun str(): String {
            i++ // "
            val sb = StringBuilder()
            while (true) {
                require(i < s.length) { "cadena sin cerrar" }
                val c = s[i++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        require(i < s.length) { "escape" }
                        when (val e = s[i++]) {
                            'n' -> sb.append('\n'); 't' -> sb.append('\t'); 'r' -> sb.append('\r')
                            'b' -> sb.append('\b'); 'f' -> sb.append('\u000c')
                            'u' -> { require(i + 4 <= s.length) { "u" }; sb.append(s.substring(i, i + 4).toInt(16).toChar()); i += 4 }
                            else -> sb.append(e)
                        }
                    }
                    else -> sb.append(c)
                }
            }
        }
        fun obj(depth: Int): Map<String, Any?> {
            i++
            val m = LinkedHashMap<String, Any?>()
            ws()
            if (i < s.length && s[i] == '}') { i++; return m }
            while (true) {
                ws(); require(i < s.length && s[i] == '"') { "clave" }
                val k = str(); ws()
                require(i < s.length && s[i] == ':') { ":" }; i++; ws()
                m[k] = value(depth + 1); ws()
                require(i < s.length) { "fin" }
                if (s[i] == ',') { i++; continue }
                require(s[i] == '}') { "}" }; i++
                return m
            }
        }
        fun arr(depth: Int): List<Any?> {
            i++
            val l = ArrayList<Any?>()
            ws()
            if (i < s.length && s[i] == ']') { i++; return l }
            while (true) {
                ws(); l += value(depth + 1); ws()
                require(i < s.length) { "fin" }
                if (s[i] == ',') { i++; continue }
                require(s[i] == ']') { "]" }; i++
                return l
            }
        }
    }
}
