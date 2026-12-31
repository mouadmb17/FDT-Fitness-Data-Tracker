package com.mouad.fdt.core.policy

import com.mouad.fdt.core.model.AppIdentity
import com.mouad.fdt.core.model.Finding
import com.mouad.fdt.core.model.Transport
import java.util.concurrent.ConcurrentHashMap

enum class AppRule(val label: String, val description: String) {
    PERMITIR("Allow and watch", "Everything goes through; FDT only analyzes it."),
    BLOQUEAR_DATOS_EN_CLARO("Block unencrypted personal data", "Stops HTTP requests that carry personal data."),
    BLOQUEAR_DATOS("Block personal data", "Stops any readable request with personal data (HTTP or decrypted HTTPS)."),
    BLOQUEAR_HTTP("Block all unencrypted HTTP", "Only encrypted traffic gets out."),
    BLOQUEAR_TODO("Block all network access", "The app cannot connect to anything."),
}

/** Confidence from which a finding counts for blocking. */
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
        if (ruleFor(app) == AppRule.BLOQUEAR_TODO) return "App rule: block all network access"
        if (host != null && matches(host, blockedHosts)) return "Blocked domain ($host)"
        return null
    }

    /** Decisión para una petición HTTP ya leída entera, antes de reenviarla. null = permitir. */
    fun checkRequest(app: AppIdentity, transport: Transport, findings: List<Finding>): String? {
        val strong = findings.filter { it.confidence >= BLOCK_CONFIDENCE }
        val cleartext = transport == Transport.HTTP
        return when (ruleFor(app)) {
            AppRule.BLOQUEAR_TODO -> "App rule: block all network access"
            AppRule.BLOQUEAR_HTTP -> if (cleartext) "App rule: unencrypted HTTP blocked" else null
            AppRule.BLOQUEAR_DATOS -> if (strong.isNotEmpty()) "Personal data detected: ${summary(strong)}" else null
            AppRule.BLOQUEAR_DATOS_EN_CLARO -> if (cleartext && strong.isNotEmpty()) "Unencrypted personal data: ${summary(strong)}" else null
            AppRule.PERMITIR -> if (globalBlockCleartextPii && cleartext && strong.isNotEmpty()) "Global block of unencrypted personal data: ${summary(strong)}" else null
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
