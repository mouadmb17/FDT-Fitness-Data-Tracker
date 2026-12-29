package com.mouad.fdt.core.policy

import com.mouad.fdt.core.model.AppIdentity
import com.mouad.fdt.core.model.Finding
import com.mouad.fdt.core.model.Transport
import java.util.concurrent.ConcurrentHashMap

enum class AppRule(val label: String, val description: String) {
    PERMITIR("Permitir y vigilar", "Todo pasa; solo se analiza."),
    BLOQUEAR_DATOS_EN_CLARO("Bloquear datos personales sin cifrar", "Corta las peticiones HTTP que llevan datos personales."),
    BLOQUEAR_DATOS("Bloquear datos personales", "Corta cualquier petición con datos personales que podamos leer (HTTP o HTTPS descifrado)."),
    BLOQUEAR_HTTP("Bloquear todo HTTP sin cifrar", "Solo deja salir tráfico cifrado."),
    BLOQUEAR_TODO("Bloquear toda la red", "La app no puede conectarse a nada."),
}

/** Umbral de confianza a partir del cual un hallazgo cuenta para bloquear. */
const val BLOCK_CONFIDENCE = 60

class Policy {
    val appRules = ConcurrentHashMap<String, AppRule>()
    /** Sufijos de dominio bloqueados siempre (ej. "picooc.com" bloquea "api.picooc.com"). */
    @Volatile var blockedHosts: Set<String> = emptySet()
    /** Dominios que nunca se intentan descifrar (apps con pinning, bancos...). */
    @Volatile var noMitmHosts: Set<String> = emptySet()
    /** Regla global: cortar cualquier petición HTTP sin cifrar con datos personales. */
    @Volatile var globalBlockCleartextPii: Boolean = false
    @Volatile var mitmEnabled: Boolean = false

    fun ruleFor(app: AppIdentity): AppRule = appRules[app.packageName] ?: AppRule.PERMITIR

    /** Decisión al abrir una conexión (antes de enviar nada). null = permitir. */
    fun checkConnection(app: AppIdentity, host: String?): String? {
        if (ruleFor(app) == AppRule.BLOQUEAR_TODO) return "Regla de la app: bloquear toda la red"
        if (host != null && matches(host, blockedHosts)) return "Dominio bloqueado ($host)"
        return null
    }

    /** Decisión para una petición HTTP ya leída entera, antes de reenviarla. null = permitir. */
    fun checkRequest(app: AppIdentity, transport: Transport, findings: List<Finding>): String? {
        val strong = findings.filter { it.confidence >= BLOCK_CONFIDENCE }
        val cleartext = transport == Transport.HTTP
        return when (ruleFor(app)) {
            AppRule.BLOQUEAR_TODO -> "Regla de la app: bloquear toda la red"
            AppRule.BLOQUEAR_HTTP -> if (cleartext) "Regla de la app: HTTP sin cifrar bloqueado" else null
            AppRule.BLOQUEAR_DATOS -> if (strong.isNotEmpty()) "Datos personales detectados: ${summary(strong)}" else null
            AppRule.BLOQUEAR_DATOS_EN_CLARO -> if (cleartext && strong.isNotEmpty()) "Datos personales sin cifrar: ${summary(strong)}" else null
            AppRule.PERMITIR -> if (globalBlockCleartextPii && cleartext && strong.isNotEmpty()) "Bloqueo global de datos personales sin cifrar: ${summary(strong)}" else null
        }
    }

    fun shouldTryMitm(host: String?): Boolean = mitmEnabled && host != null && !matches(host, noMitmHosts)

    private fun summary(f: List<Finding>) = f.map { it.category.label }.distinct().joinToString(", ")

    companion object {
        fun matches(host: String, suffixes: Set<String>): Boolean {
            val h = host.lowercase().trimEnd('.')
            return suffixes.any { s -> val x = s.lowercase().trim().trimStart('.'); x.isNotEmpty() && (h == x || h.endsWith(".$x")) }
        }
    }
}
