package com.mouad.fdt.data

import android.content.Context
import com.mouad.fdt.core.inspect.PiiDetector
import com.mouad.fdt.core.inspect.UserCanary
import com.mouad.fdt.core.policy.AppRule
import com.mouad.fdt.core.policy.Policy
import org.json.JSONObject

enum class MonitorMode(val label: String, val description: String) {
    TODAS("Todas las apps", "Captura el tráfico de todo el móvil."),
    FITNESS("Solo apps de fitness/salud", "Solo las apps detectadas como fitness/salud (menos ruido)."),
    SELECCIONADAS("Solo las que elija", "Solo las apps que marques en su ficha."),
}

/** Tus datos para buscarlos en el tráfico. Se guardan solo en este móvil. */
data class MyData(
    val email: String = "", val name: String = "", val phone: String = "", val birthdate: String = "",
    val weight: String = "", val height: String = "", val extra: String = "",
) {
    fun canaries(): List<UserCanary> = buildList {
        if (email.isNotBlank()) add(UserCanary("email", email.trim()))
        if (name.isNotBlank()) add(UserCanary("nombre", name.trim()))
        if (phone.isNotBlank()) {
            add(UserCanary("teléfono", phone.trim()))
            val digits = phone.filter { it.isDigit() }
            if (digits.length >= 9) add(UserCanary("teléfono (sin prefijo)", digits.takeLast(9)))
        }
        if (birthdate.isNotBlank()) add(UserCanary("fecha de nacimiento", birthdate.trim()))
        if (weight.isNotBlank()) add(UserCanary("peso", weight.trim(), numeric = true))
        if (height.isNotBlank()) add(UserCanary("altura", height.trim(), numeric = true))
        extra.split('\n', ',').map { it.trim() }.filter { it.length >= 3 }.forEach { add(UserCanary("dato vigilado «$it»", it)) }
    }
}

class Settings(context: Context) {
    private val p = context.getSharedPreferences("fdt", Context.MODE_PRIVATE)

    var monitorMode: MonitorMode
        get() = runCatching { MonitorMode.valueOf(p.getString("mode", null)!!) }.getOrDefault(MonitorMode.TODAS)
        set(v) = p.edit().putString("mode", v.name).apply()
    var selectedPackages: Set<String>
        get() = p.getStringSet("selected", emptySet())!!.toSet()
        set(v) = p.edit().putStringSet("selected", v).apply()
    var mitmEnabled: Boolean
        get() = p.getBoolean("mitm", false)
        set(v) = p.edit().putBoolean("mitm", v).apply()
    var globalBlockCleartextPii: Boolean
        get() = p.getBoolean("globalBlock", false)
        set(v) = p.edit().putBoolean("globalBlock", v).apply()
    var notifyFindings: Boolean
        get() = p.getBoolean("notify", true)
        set(v) = p.edit().putBoolean("notify", v).apply()
    var notifyDecrypted: Boolean
        get() = p.getBoolean("notifyDecrypted", false)
        set(v) = p.edit().putBoolean("notifyDecrypted", v).apply()
    var blockedHosts: String
        get() = p.getString("blockedHosts", "")!!
        set(v) = p.edit().putString("blockedHosts", v).apply()
    var noMitmHosts: String
        get() = p.getString("noMitmHosts", DEFAULT_NO_MITM)!!
        set(v) = p.edit().putString("noMitmHosts", v).apply()
    var customDns: String
        get() = p.getString("dns", "")!!
        set(v) = p.edit().putString("dns", v).apply()

    var appRules: Map<String, AppRule>
        get() = runCatching {
            val o = JSONObject(p.getString("rules", "{}")!!)
            o.keys().asSequence().mapNotNull { k -> runCatching { k to AppRule.valueOf(o.getString(k)) }.getOrNull() }.toMap()
        }.getOrDefault(emptyMap())
        set(v) = p.edit().putString("rules", JSONObject(v.mapValues { it.value.name }).toString()).apply()

    var myData: MyData
        get() = runCatching {
            val o = JSONObject(p.getString("myData", "{}")!!)
            MyData(o.optString("email"), o.optString("name"), o.optString("phone"), o.optString("birthdate"),
                o.optString("weight"), o.optString("height"), o.optString("extra"))
        }.getOrDefault(MyData())
        set(v) = p.edit().putString("myData", JSONObject().apply {
            put("email", v.email); put("name", v.name); put("phone", v.phone); put("birthdate", v.birthdate)
            put("weight", v.weight); put("height", v.height); put("extra", v.extra)
        }.toString()).apply()

    fun setRule(pkg: String, rule: AppRule) {
        appRules = appRules.toMutableMap().apply { if (rule == AppRule.PERMITIR) remove(pkg) else put(pkg, rule) }
    }

    /** Copia los ajustes a los objetos que usa el motor (se puede llamar en caliente). */
    fun applyTo(policy: Policy, detector: PiiDetector) {
        policy.appRules.clear()
        policy.appRules.putAll(appRules)
        policy.blockedHosts = lines(blockedHosts)
        policy.noMitmHosts = lines(noMitmHosts)
        policy.globalBlockCleartextPii = globalBlockCleartextPii
        policy.mitmEnabled = mitmEnabled
        detector.canaries = myData.canaries()
    }

    private fun lines(s: String) = s.split('\n', ',', ' ').map { it.trim().lowercase() }.filter { it.isNotEmpty() && !it.startsWith("#") }.toSet()

    companion object {
        /**
         * Servicios con certificate pinning conocido: descifrarlos solo rompe la conexión.
         * (Si una app rechaza el certificado, el motor también lo aprende solo durante 30 min.)
         */
        const val DEFAULT_NO_MITM = "play.googleapis.com\nandroid.clients.google.com\nmtalk.google.com\nwhatsapp.net\nfacebook.com\ninstagram.com"
    }
}
