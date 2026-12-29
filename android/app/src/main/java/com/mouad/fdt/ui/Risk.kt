package com.mouad.fdt.ui

import androidx.compose.ui.graphics.Color
import com.mouad.fdt.core.model.Finding
import com.mouad.fdt.core.model.HttpExchange
import com.mouad.fdt.core.model.PiiCategory
import com.mouad.fdt.core.policy.BLOCK_CONFIDENCE
import com.mouad.fdt.core.store.AppStats
import com.mouad.fdt.data.KnownIssue

/** Resumen de exposición de una app en esta sesión, con una puntuación 0–100. */
data class Exposure(
    val score: Int,
    val level: String,
    val color: Color,
    val cleartextCategories: Set<PiiCategory>,
    val encryptedCategories: Set<PiiCategory>,
    val summary: String,
)

object Risk {
    fun of(stats: AppStats?, exchanges: List<HttpExchange>, streamFindings: List<Finding>, known: KnownIssue?): Exposure {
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
        score = score.coerceIn(0, 100)

        val (level, color) = when {
            stats == null && known == null -> "Sin analizar" to Slate
            score >= 60 -> "Riesgo alto" to Artery
            score >= 25 -> "Riesgo medio" to Iodine
            stats == null -> "Con antecedentes" to Iodine
            else -> "Riesgo bajo" to Surgical
        }
        val summary = when {
            clearCats.isNotEmpty() -> "Envía sin cifrar: " + clearCats.joinToString(", ") { categoryShort(it).lowercase() }
            (stats?.cleartextConnections ?: 0) > 0 -> "Usa HTTP sin cifrar, sin datos personales detectados"
            encCats.isNotEmpty() -> "Datos personales solo por HTTPS"
            stats != null -> "Sin datos personales detectados"
            known != null -> "Tiene antecedentes publicados; pruébala"
            else -> "Aún sin tráfico en esta sesión"
        }
        return Exposure(score, level, color, clearCats, encCats, summary)
    }
}
