package com.mouad.fdt.ui

import androidx.compose.ui.graphics.Color
import com.mouad.fdt.core.model.Finding
import com.mouad.fdt.core.model.HttpExchange
import com.mouad.fdt.core.model.PiiCategory
import com.mouad.fdt.core.policy.BLOCK_CONFIDENCE
import com.mouad.fdt.core.report.Explain
import com.mouad.fdt.core.report.TlsVerdict
import com.mouad.fdt.core.store.AppStats
import com.mouad.fdt.data.KnownIssue

/** What an app exposed during this session, with a 0–100 score. */
data class Exposure(
    val score: Int,
    val level: String,
    val color: Color,
    val cleartextCategories: Set<PiiCategory>,
    val encryptedCategories: Set<PiiCategory>,
    val summary: String,
    val tls: TlsVerdict? = null,
)

object Risk {
    fun of(stats: AppStats?, exchanges: List<HttpExchange>, streamFindings: List<Finding>, known: KnownIssue?, tls: TlsVerdict? = null): Exposure {
        val strong = { f: Finding -> f.confidence >= BLOCK_CONFIDENCE }
        val clear = (exchanges.filter { it.isCleartext }.flatMap { it.findings } + streamFindings).filter(strong)
        val enc = exchanges.filter { !it.isCleartext }.flatMap { it.findings }.filter(strong)
        val clearCats = clear.map { it.category }.toSet()
        val encCats = enc.map { it.category }.toSet()

        var score = 0
        if (clear.isNotEmpty()) score += 45 + minOf(20, clear.size * 2)
        if (PiiCategory.SALUD in clearCats) score += 15
        if (PiiCategory.CREDENCIAL in clearCats) score += 15
        if (PiiCategory.PROPIO in clearCats) score += 10
        if (clear.isEmpty() && (stats?.cleartextConnections ?: 0) > 0) score += 15
        if (enc.isNotEmpty()) score += minOf(15, 5 + enc.size)
        if (known != null) score += 10
        if (tls == TlsVerdict.ACEPTA_CUALQUIERA) score += 40
        if (tls == TlsVerdict.CONFIA_USUARIO) score += 10
        score = score.coerceIn(0, 100)

        val (level, color) = when {
            stats == null && known == null -> "Not tested" to Muted
            score >= 60 -> "High risk" to Leak
            score >= 25 -> "Medium risk" to Caution
            stats == null -> "Known issue" to Caution
            else -> "Low risk" to Safe
        }
        val summary = when {
            clearCats.isNotEmpty() || tls != null || (stats?.cleartextConnections ?: 0) > 0 ->
                Explain.verdict(clearCats, encCats, stats?.cleartextConnections ?: 0, tls)
            encCats.isNotEmpty() -> "Personal data only over HTTPS"
            stats != null -> "No personal data detected"
            known != null -> "${known.kindLabel}. ${if (known.status == "Unknown") "Status unknown" else known.status}" + if (known.year > 0) ", ${known.year}." else "."
            else -> "No traffic this session"
        }
        return Exposure(score, level, color, clearCats, encCats, summary, tls)
    }
}
