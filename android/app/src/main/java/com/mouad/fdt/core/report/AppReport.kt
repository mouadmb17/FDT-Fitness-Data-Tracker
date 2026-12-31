package com.mouad.fdt.core.report

import com.mouad.fdt.core.inspect.PiiDetector
import com.mouad.fdt.core.model.ConnectionRecord
import com.mouad.fdt.core.model.Finding
import com.mouad.fdt.core.model.HttpExchange
import com.mouad.fdt.core.model.PiiCategory
import com.mouad.fdt.core.model.Transport
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Text report of what an app sent during the session, to share it (email, notes, a report to the vendor).
 * Personal data values are masked; passwords, tokens and locations are fully hidden.
 */
object AppReport {

    data class Input(
        val label: String,
        val packageName: String,
        val version: String?,
        val connections: List<ConnectionRecord>,
        val exchanges: List<HttpExchange>,
        val streamFindings: List<Finding>,
        val tls: TlsVerdict?,
        val knownIssue: String?,
        val minConfidence: Int,
        val now: Long = System.currentTimeMillis(),
    )

    fun build(i: Input): String {
        val sb = StringBuilder()
        val strong = { f: Finding -> f.confidence >= i.minConfidence }
        val clearEx = i.exchanges.filter { it.isCleartext }
        val clearFindings = clearEx.flatMap { e -> e.findings.filter(strong).map { e to it } }
        val clearCats = (clearFindings.map { it.second.category } + i.streamFindings.filter(strong).map { it.category }).toSet()
        val encCats = i.exchanges.filter { !it.isCleartext }.flatMap { it.findings.filter(strong) }.map { it.category }.toSet()
        val clearConns = i.connections.filter { it.transport == Transport.HTTP || it.transport == Transport.TCP_EN_CLARO }

        sb.appendLine("FDT report: ${i.label}")
        sb.appendLine("Package: ${i.packageName}" + (i.version?.let { ", version $it" } ?: ""))
        sb.appendLine("Generated: ${dateTime(i.now)} (phone time)")
        sb.appendLine()
        sb.appendLine("Summary")
        sb.appendLine(Explain.verdict(clearCats, encCats, clearConns.size, i.tls))
        val byT = i.connections.groupingBy { it.transport }.eachCount()
        sb.appendLine(
            "Connections: ${i.connections.size} (${clearConns.size} unencrypted, ${byT[Transport.HTTPS_DESCIFRADO] ?: 0} HTTPS decrypted, " +
                "${(byT[Transport.HTTPS_METADATOS] ?: 0) + (byT[Transport.HTTPS_NO_DESCIFRABLE] ?: 0)} HTTPS not readable)",
        )
        i.knownIssue?.let { sb.appendLine("Known issue: $it") }

        if (clearConns.isNotEmpty()) {
            sb.appendLine()
            sb.appendLine("Unencrypted destinations")
            clearConns.groupBy { "${it.displayHost}:${it.dstPort}" }.entries
                .sortedByDescending { (_, cs) -> cs.sumOf { it.bytesUp.get() } }
                .forEach { (h, cs) -> sb.appendLine("- $h: ${cs.size} connection(s), ${bytes(cs.sumOf { it.bytesUp.get() })} sent") }
        }

        if (clearFindings.isNotEmpty() || i.streamFindings.any(strong)) {
            sb.appendLine()
            sb.appendLine("Unencrypted personal data")
            clearFindings.distinctBy { (e, f) -> listOf(f.category, f.key, e.host, pathOf(e.url)) }
                .sortedBy { Explain.bySeverity(PiiCategory.entries).indexOf(it.second.category) }
                .forEach { (e, f) ->
                    sb.appendLine("- ${f.category.label}: field \"${f.key}\" (${f.location.label.lowercase()}) in ${e.method} ${safeUrl(e.url)}. Value: ${hide(f)}")
                }
            i.streamFindings.filter(strong).distinctBy { it.category to it.key }.forEach { f ->
                sb.appendLine("- ${f.category.label}: \"${f.key}\" in an unencrypted TCP stream. Value: ${hide(f)}")
            }
            sb.appendLine()
            sb.appendLine("What it means")
            Explain.bySeverity(clearCats).forEach { sb.appendLine("- ${Explain.cleartextRisk(it)}") }
        }

        i.tls?.let { v ->
            sb.appendLine()
            sb.appendLine("TLS validation: ${v.title}")
            sb.appendLine(v.detail)
            val hosts = TlsCheck.acceptedHosts(i.connections)
            if (hosts.isNotEmpty()) sb.appendLine("Affected domains: " + hosts.take(15).joinToString(", ") + if (hosts.size > 15) " and ${hosts.size - 15} more" else "")
        }

        if (clearEx.isNotEmpty()) {
            sb.appendLine()
            sb.appendLine(if (clearEx.size > 20) "Unencrypted HTTP requests (first 20 of ${clearEx.size})" else "Unencrypted HTTP requests")
            clearEx.sortedBy { it.time }.take(20).forEach { e ->
                val status = when { e.blockedReason != null -> "blocked by FDT"; e.status > 0 -> "${e.status}"; else -> "no response" }
                sb.appendLine("- ${time(e.time)} ${e.method} ${safeUrl(e.url)} → $status")
            }
        }

        sb.appendLine()
        sb.appendLine("Personal data values are hidden and URL query values are removed. Report generated with FDT.")
        return sb.toString()
    }

    /** Credentials and location fully hidden (part of a coordinate already places someone); everything else uses FDT's mask. */
    fun hide(f: Finding): String =
        if (f.category == PiiCategory.CREDENCIAL || f.category == PiiCategory.UBICACION) "•••• (hidden)" else PiiDetector.mask(f.value)

    /** Removes query values but keeps the keys, to show what is sent without revealing it. */
    fun safeUrl(url: String): String {
        val q = url.indexOf('?')
        if (q < 0) return url
        val keys = url.substring(q + 1).split('&').filter { it.isNotEmpty() }.joinToString("&") { it.substringBefore('=') + "=…" }
        return url.substring(0, q) + "?" + keys
    }

    private fun pathOf(url: String) = url.substringBefore('?')

    private fun dateTime(t: Long) = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.ROOT).format(Date(t))
    private fun time(t: Long) = SimpleDateFormat("HH:mm:ss", Locale.ROOT).format(Date(t))

    fun bytes(b: Long): String = when {
        b < 1024 -> "$b B"
        b < 1024 * 1024 -> String.format(Locale.ROOT, "%.1f KB", b / 1024.0)
        else -> String.format(Locale.ROOT, "%.1f MB", b / 1024.0 / 1024.0)
    }
}
