package com.mouad.fdt.core.export

import com.mouad.fdt.core.inspect.MiniJson.quote
import com.mouad.fdt.core.model.ConnectionRecord
import com.mouad.fdt.core.model.HttpExchange
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Exporta las peticiones capturadas como HAR 1.2. Se puede abrir con el index.html del repo,
 * con las DevTools de Chrome o con cualquier visor HAR. Los hallazgos van en "_fdt".
 */
object HarExport {
    fun toHar(
        exchanges: List<HttpExchange>,
        includeValues: Boolean = false,
        connections: List<ConnectionRecord> = emptyList(),
    ): String {
        val iso = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
        val sb = StringBuilder()
        sb.append("{\"log\":{\"version\":\"1.2\",\"creator\":{\"name\":\"FDT Fitness Data Tracker\",\"version\":\"1.0\"},\"entries\":[")
        exchanges.forEachIndexed { i, e ->
            if (i > 0) sb.append(',')
            val bodyText = String(e.requestBody, Charsets.UTF_8)
            val isText = bodyText.none { it == '\uFFFD' }
            val query = e.url.substringAfter('?', "").split('&').filter { it.isNotEmpty() }
            sb.append('{')
            sb.append("\"startedDateTime\":").append(quote(iso.format(Date(e.time)))).append(',')
            sb.append("\"time\":").append(if (e.finishedAt > 0) e.finishedAt - e.time else 0).append(',')
            sb.append("\"request\":{")
            sb.append("\"method\":").append(quote(e.method)).append(',')
            sb.append("\"url\":").append(quote(e.url)).append(',')
            sb.append("\"httpVersion\":").append(quote(e.httpVersion)).append(',')
            sb.append("\"headers\":").append(headers(e.requestHeaders, includeValues)).append(',')
            sb.append("\"queryString\":[").append(query.joinToString(",") {
                "{\"name\":${quote(it.substringBefore('='))},\"value\":${quote(if (includeValues) it.substringAfter('=', "") else "…")}}"
            }).append("],")
            sb.append("\"cookies\":[],\"headersSize\":-1,\"bodySize\":").append(e.requestBodySize)
            if (e.requestBody.isNotEmpty()) {
                sb.append(",\"postData\":{\"mimeType\":").append(quote(e.requestHeader("content-type") ?: "")).append(',')
                if (!includeValues) sb.append("\"text\":").append(quote("(oculto; exporta con valores para verlo)"))
                else if (isText) sb.append("\"text\":").append(quote(bodyText))
                else sb.append("\"text\":").append(quote(Base64.getEncoder().encodeToString(e.requestBody))).append(",\"encoding\":\"base64\"")
                sb.append('}')
            }
            sb.append("},")
            sb.append("\"response\":{\"status\":").append(e.status).append(",\"statusText\":").append(quote(e.statusText))
            sb.append(",\"httpVersion\":\"HTTP/1.1\",\"headers\":").append(headers(e.responseHeaders, true))
            sb.append(",\"cookies\":[],\"content\":{\"size\":").append(e.responseBytes).append(",\"mimeType\":")
            sb.append(quote(e.responseHeaders.firstOrNull { it.first.equals("content-type", true) }?.second ?: "")).append("},")
            sb.append("\"redirectURL\":\"\",\"headersSize\":-1,\"bodySize\":").append(e.responseBytes).append("},")
            sb.append("\"cache\":{},\"timings\":{\"send\":0,\"wait\":0,\"receive\":0},")
            sb.append("\"_fdt\":{\"app\":").append(quote(e.app.packageName))
            sb.append(",\"transport\":").append(quote(e.transport.name))
            sb.append(",\"blocked\":").append(e.blockedReason?.let { quote(it) } ?: "null")
            sb.append(",\"findings\":[").append(e.findings.joinToString(",") {
                "{\"category\":${quote(it.category.name)},\"key\":${quote(it.key)},\"location\":${quote(it.location.name)}," +
                    "\"reason\":${quote(it.reason)},\"confidence\":${it.confidence}" +
                    (if (includeValues) ",\"value\":${quote(it.value)}" else "") + "}"
            }).append("]}")
            sb.append('}')
        }
        sb.append("]")
        // Todas las conexiones de la sesión (también las HTTPS que solo vemos por metadatos).
        sb.append(",\"_fdtConnections\":[")
        connections.forEachIndexed { i, c ->
            if (i > 0) sb.append(',')
            sb.append("{\"id\":").append(c.id)
            sb.append(",\"started\":").append(quote(iso.format(Date(c.startedAt))))
            sb.append(",\"durationMs\":").append(if (c.endedAt > 0) c.endedAt - c.startedAt else -1)
            sb.append(",\"app\":").append(quote(c.app.packageName))
            sb.append(",\"uid\":").append(c.app.uid)
            sb.append(",\"protocol\":").append(quote(c.protocol))
            sb.append(",\"ip\":").append(quote(c.dstIp)).append(",\"port\":").append(c.dstPort)
            sb.append(",\"host\":").append(c.host?.let { quote(it) } ?: "null")
            sb.append(",\"sni\":").append(c.sni?.let { quote(it) } ?: "null")
            sb.append(",\"alpn\":").append(c.alpn?.let { quote(it) } ?: "null")
            sb.append(",\"transport\":").append(quote(c.transport.name))
            sb.append(",\"up\":").append(c.bytesUp.get()).append(",\"down\":").append(c.bytesDown.get())
            sb.append(",\"findings\":").append(c.findingCount)
            sb.append(",\"blocked\":").append(c.blockedReason?.let { quote(it) } ?: "null")
            sb.append(",\"note\":").append(c.note?.let { quote(it) } ?: "null")
            sb.append('}')
        }
        sb.append("]}}")
        return sb.toString()
    }

    private fun headers(h: List<Pair<String, String>>, values: Boolean): String = h.joinToString(",", "[", "]") { (k, v) ->
        val sensitive = k.equals("authorization", true) || k.equals("cookie", true)
        "{\"name\":${quote(k)},\"value\":${quote(if (values || !sensitive) v else "…")}}"
    }
}
