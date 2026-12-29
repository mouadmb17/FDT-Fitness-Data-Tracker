package com.mouad.fdt.core.inspect

import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.zip.GZIPInputStream
import java.util.zip.Inflater
import java.util.zip.InflaterInputStream

/** [consumed] = bytes ya leídos del flujo, para poder reenviarlos si no era HTTP. */
class HttpParseException(msg: String, val consumed: ByteArray = ByteArray(0)) : IOException(msg)

/** Lector con buffer propio: líneas CRLF y bloques exactos, sin perder bytes. */
class ByteReader(private val input: InputStream, private val onRead: (Int) -> Unit = {}) {
    private val buf = ByteArray(64 * 1024)
    private var pos = 0
    private var lim = 0

    private fun fill(): Boolean {
        if (pos < lim) return true
        val n = input.read(buf, 0, buf.size)
        if (n <= 0) return false
        onRead(n)
        pos = 0; lim = n
        return true
    }

    /** -1 si el flujo terminó antes de leer nada. */
    fun peekByte(): Int = if (fill()) buf[pos].toInt() and 0xff else -1

    /** Bytes ya leídos del socket que aún no se han consumido. */
    fun drainBuffered(): ByteArray { val r = buf.copyOfRange(pos, lim); pos = lim; return r }

    /** Línea terminada en LF (incluye el CRLF en [raw]). null si EOF sin datos. */
    fun readLine(raw: ByteArrayOutputStream, max: Int = 16 * 1024): String? {
        val start = raw.size()
        while (true) {
            if (!fill()) {
                if (raw.size() == start) return null
                throw EOFException("línea incompleta")
            }
            var i = pos
            while (i < lim && buf[i] != '\n'.code.toByte()) i++
            if (i < lim) {
                raw.write(buf, pos, i + 1 - pos)
                pos = i + 1
                val bytes = raw.toByteArray()
                var end = bytes.size - 1
                if (end > start && bytes[end - 1] == '\r'.code.toByte()) end--
                return String(bytes, start, end - start, Charsets.ISO_8859_1)
            }
            raw.write(buf, pos, lim - pos)
            pos = lim
            if (raw.size() - start > max) throw HttpParseException("línea demasiado larga")
        }
    }

    /** Copia exactamente n bytes a [out] (y a [tap] si no es null, hasta tapLimit). */
    fun copyExactly(n: Long, out: OutputStream?, tap: ByteArrayOutputStream? = null, tapLimit: Int = 0) {
        var left = n
        while (left > 0) {
            if (!fill()) throw EOFException("faltan $left bytes")
            val k = minOf(left, (lim - pos).toLong()).toInt()
            out?.write(buf, pos, k)
            if (tap != null && tap.size() < tapLimit) tap.write(buf, pos, minOf(k, tapLimit - tap.size()))
            pos += k
            left -= k
        }
    }

    /** Copia hasta EOF. Devuelve bytes copiados. */
    fun copyToEnd(out: OutputStream): Long {
        var total = 0L
        while (fill()) {
            out.write(buf, pos, lim - pos)
            total += lim - pos
            pos = lim
            out.flush()
        }
        return total
    }
}

class HttpRequest(
    val method: String,
    val target: String,
    val version: String,
    val headers: List<Pair<String, String>>,
    /** Bytes exactos a reenviar (cabecera, quizá sin "Expect", más el cuerpo completo). */
    val raw: ByteArray,
    /** Cuerpo para analizar: sin chunked y descomprimido, recortado. */
    val body: ByteArray,
    val bodySize: Long,
    val bodyTruncated: Boolean,
    /** Bytes de cuerpo (Content-Length) que aún hay que pasar tal cual tras [raw]. */
    val remainingToStream: Long,
    val expectContinue: Boolean,
    val bodyNote: String?,
) {
    fun header(name: String): String? = headers.firstOrNull { it.first.equals(name, true) }?.second
    val isUpgrade: Boolean get() = header("upgrade") != null && (header("connection")?.contains("upgrade", true) == true)
    val host: String? get() = header("host")?.substringBefore(':')?.trim()?.lowercase()?.ifEmpty { null }
}

class HttpResponseInfo(val version: String, val status: Int, val reason: String, val headers: List<Pair<String, String>>, val bodyBytes: Long)

object Http {
    val METHODS = listOf("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE", "PROPFIND")

    /** ¿Empieza el flujo como una petición HTTP/1.x? */
    fun looksLikeRequest(first: ByteArray, len: Int = first.size): Boolean {
        val s = String(first, 0, minOf(len, 10), Charsets.ISO_8859_1)
        return METHODS.any { s.startsWith("$it ") }
    }

    const val MAX_BUFFERED_BODY = 8L * 1024 * 1024
    const val MAX_ANALYZED_BODY = 512 * 1024

    /**
     * Lee una petición completa. Devuelve null si el cliente cerró limpiamente entre peticiones.
     * Si el cuerpo es muy grande (Content-Length), solo se guardan los primeros bytes y el resto
     * se indica en [HttpRequest.remainingToStream] para reenviarlo sin bufferizar.
     */
    fun readRequest(r: ByteReader, onContinue: (() -> Unit)? = null): HttpRequest? {
        val head = ByteArrayOutputStream()
        var line: String?
        // Saltar CRLF sueltos entre peticiones.
        do { head.reset(); line = r.readLine(head) ?: return null } while (line!!.isEmpty())
        val parts = line.split(' ')
        if (parts.size < 3 || parts[0] !in METHODS || !parts[2].startsWith("HTTP/")) throw HttpParseException("no es HTTP: ${line.take(60)}", head.toByteArray())
        val headers = try { readHeaders(r, head) } catch (e: HttpParseException) { throw HttpParseException(e.message ?: "cabeceras", head.toByteArray()) }
        val keptHead = ByteArrayOutputStream()
        // "Expect: 100-continue": contestamos nosotros el 100 y quitamos la cabecera al reenviar,
        // porque necesitamos el cuerpo completo ANTES de decidir si se deja pasar.
        val expect = headers.any { it.first.equals("expect", true) && it.second.contains("100-continue", true) }
        if (!expect) {
            keptHead.write(head.toByteArray())
        } else {
            val text = String(head.toByteArray(), Charsets.ISO_8859_1)
            val lines = text.split('\n')
            for (l in lines) {
                if (l.isEmpty()) continue
                val bare = l.trimEnd('\r')
                if (bare.startsWith("expect:", true) && bare.contains("100-continue", true)) continue
                if (bare.isEmpty()) continue
                keptHead.write((bare + "\r\n").toByteArray(Charsets.ISO_8859_1))
            }
            keptHead.write("\r\n".toByteArray())
            onContinue?.invoke()
        }
        val method = parts[0]
        val te = headers.firstOrNull { it.first.equals("transfer-encoding", true) }?.second
        val cl = headers.firstOrNull { it.first.equals("content-length", true) }?.second?.trim()?.toLongOrNull()
        val ce = headers.firstOrNull { it.first.equals("content-encoding", true) }?.second?.trim()?.lowercase()

        val rawBody = ByteArrayOutputStream()
        val wireBody = ByteArrayOutputStream() // cuerpo sin chunked
        var size = 0L
        var remaining = 0L
        var truncated = false
        val pendingExpect = expect
        if (te != null && te.contains("chunked", true)) {
            while (true) {
                val sizeLine = r.readLine(rawBody) ?: throw EOFException("chunked")
                val n = sizeLine.substringBefore(';').trim().toLongOrNull(16) ?: throw HttpParseException("chunk inválido")
                if (n == 0L) {
                    // trailers
                    while (true) { val t = r.readLine(rawBody) ?: break; if (t.isEmpty()) break }
                    break
                }
                size += n
                if (size > MAX_BUFFERED_BODY) throw HttpParseException("cuerpo chunked demasiado grande")
                r.copyExactly(n, rawBody, wireBody, MAX_BUFFERED_BODY.toInt())
                r.readLine(rawBody)
            }
        } else if (cl != null && cl > 0) {
            size = cl
            if (cl <= MAX_BUFFERED_BODY) {
                r.copyExactly(cl, rawBody, wireBody, cl.toInt())
            } else {
                val first = 256L * 1024
                r.copyExactly(first, rawBody, wireBody, first.toInt())
                remaining = cl - first
                truncated = true
            }
        }
        var note: String? = null
        var analyzed = wireBody.toByteArray()
        if (ce != null && ce != "identity" && analyzed.isNotEmpty()) {
            val d = decompress(analyzed, ce)
            if (d != null) analyzed = d else note = "Cuerpo comprimido con '$ce' (no se pudo descomprimir para analizarlo)"
        }
        if (analyzed.size > MAX_ANALYZED_BODY) { analyzed = analyzed.copyOf(MAX_ANALYZED_BODY); truncated = true }

        val out = ByteArrayOutputStream(keptHead.size() + rawBody.size())
        out.write(keptHead.toByteArray()); out.write(rawBody.toByteArray())
        return HttpRequest(method, parts[1], parts[2].trim(), headers, out.toByteArray(), analyzed, size, truncated, remaining, pendingExpect, note)
    }

    fun readHeaders(r: ByteReader, raw: ByteArrayOutputStream): List<Pair<String, String>> {
        val headers = ArrayList<Pair<String, String>>()
        while (true) {
            val h = r.readLine(raw) ?: throw EOFException("cabeceras incompletas")
            if (h.isEmpty()) break
            if (raw.size() > 128 * 1024) throw HttpParseException("cabeceras demasiado grandes")
            val idx = h.indexOf(':')
            if (idx > 0) headers += h.substring(0, idx).trim() to h.substring(idx + 1).trim()
        }
        return headers
    }

    /**
     * Lee la cabecera de una respuesta y la reenvía al cliente junto con el cuerpo, en streaming
     * (no se bufferiza la respuesta). Devuelve null si el servidor cerró sin responder.
     */
    fun relayResponse(
        r: ByteReader,
        out: OutputStream,
        requestMethod: String?,
        onHead: ((HttpResponseInfo) -> Unit)? = null,
        methodProvider: (() -> String?)? = null,
    ): HttpResponseInfo? {
        val head = ByteArrayOutputStream()
        val status = r.readLine(head) ?: return null
        val p = status.split(' ', limit = 3)
        val code = if (p.size >= 2 && p[0].startsWith("HTTP/")) p[1].toIntOrNull() else null
        if (code == null) { out.write(head.toByteArray()); throw HttpParseException("respuesta no HTTP") }
        val headers = try { readHeaders(r, head) } catch (e: HttpParseException) { out.write(head.toByteArray()); throw e }
        out.write(head.toByteArray())
        out.flush()
        // El estado se conoce ya aquí: no esperar a que termine el cuerpo (puede ir "hasta cierre").
        onHead?.invoke(HttpResponseInfo(p[0], code, p.getOrElse(2) { "" }, headers, -1))
        val te = headers.firstOrNull { it.first.equals("transfer-encoding", true) }?.second
        val cl = headers.firstOrNull { it.first.equals("content-length", true) }?.second?.trim()?.toLongOrNull()
        var body = 0L
        val method = methodProvider?.invoke() ?: requestMethod
        val noBody = method == "HEAD" || code in 100..199 || code == 204 || code == 304
        if (!noBody) {
            if (te != null && te.contains("chunked", true)) {
                val line = ByteArrayOutputStream()
                while (true) {
                    line.reset()
                    val sl = r.readLine(line) ?: throw EOFException("chunked")
                    out.write(line.toByteArray())
                    val n = sl.substringBefore(';').trim().toLongOrNull(16) ?: throw HttpParseException("chunk")
                    if (n == 0L) {
                        while (true) { line.reset(); val t = r.readLine(line) ?: break; out.write(line.toByteArray()); if (t.isEmpty()) break }
                        break
                    }
                    r.copyExactly(n, out); body += n
                    line.reset(); r.readLine(line); out.write(line.toByteArray())
                    out.flush()
                }
            } else if (cl != null) {
                r.copyExactly(cl, out); body = cl
            } else {
                body = r.copyToEnd(out) // hasta cierre
            }
        }
        out.flush()
        return HttpResponseInfo(p[0], code, p.getOrElse(2) { "" }, headers, body)
    }

    fun decompress(data: ByteArray, encoding: String, limit: Int = 4 * 1024 * 1024): ByteArray? = try {
        val stream: InputStream = when (encoding) {
            "gzip", "x-gzip" -> GZIPInputStream(data.inputStream())
            "deflate" -> {
                // Algunos servidores mandan deflate "crudo" sin cabecera zlib.
                val zlib = (data.size > 1 && (data[0].toInt() and 0x0f) == 8 && ((data[0].toInt() and 0xff) * 256 + (data[1].toInt() and 0xff)) % 31 == 0)
                InflaterInputStream(data.inputStream(), Inflater(!zlib))
            }
            else -> return null
        }
        val out = ByteArrayOutputStream()
        val b = ByteArray(16 * 1024)
        while (true) {
            val n = stream.read(b)
            if (n < 0) break
            out.write(b, 0, n)
            if (out.size() > limit) break
        }
        out.toByteArray()
    } catch (_: Exception) { null }

    fun blockedResponse(reason: String): ByteArray {
        val body = "Bloqueado por FDT Fitness Data Tracker\n$reason\n".toByteArray(Charsets.UTF_8)
        val head = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: ${body.size}\r\n" +
            "Connection: close\r\nX-FDT-Blocked: 1\r\n\r\n"
        return head.toByteArray(Charsets.ISO_8859_1) + body
    }
}
