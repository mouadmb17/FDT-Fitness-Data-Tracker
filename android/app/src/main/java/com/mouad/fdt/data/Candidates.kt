package com.mouad.fdt.data

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri

/**
 * Apps que merece la pena probar con FDT: pulseras, relojes y básculas baratas con SDKs de
 * analítica chinos, el mismo perfil que PICOOC. No es una lista de culpables: es por dónde empezar.
 * Se instalan desde Google Play (nunca desde webs de APKs).
 */
data class Candidate(val name: String, val kind: String, val why: String, val pkg: String? = null, val query: String? = null)

object Candidates {
    val list = listOf(
        Candidate("FitCloudPro", "Relojes baratos", "Probada: todo cifrado", "com.topstep.fitcloudpro"),
        Candidate("WearPro", "Relojes baratos", "Probada: 30 destinos, cifrado", "com.dtno1.WearPro"),
        Candidate("FunDo Health", "Relojes baratos", "Probada: todo cifrado", "com.cqkct.fundo.health"),
        Candidate("Yoho Sports", "Pulseras baratas", "No sale en el emulador"),
        Candidate("Zeroner Health Pro", "Pulseras baratas", "No sale en el emulador"),
        Candidate("H Band", "Relojes baratos", "SDK MobTech por HTTP", "com.veepoo.hband"),
        // Ya probadas en el emulador
        Candidate("Feelfit", "Básculas baratas", "Actualizaciones por HTTP", "com.qingniu.feelfit"),
        Candidate("Da Fit", "Relojes baratos", "Relojes MOYOUNG"),
        Candidate("Lefun Health", "Relojes baratos", "Relojes TJD"),
        Candidate("GloryFit", "Relojes baratos", "Relojes genéricos (UTE)"),
        Candidate("OKOK International", "Básculas baratas", "Básculas Chipsea", "com.chipsea.btcontrol.en"),
        Candidate("HryFine", "Pulseras baratas", "Se cierra en el emulador"),
        Candidate("Wearfit Pro", "Relojes baratos", "No compatible con el emulador", "com.wakeup.howear"),
        Candidate("FitPro", "Pulseras baratas", "No compatible con el emulador"),
    )

    /** Abre la ficha (si sabemos el paquete) o la búsqueda en Google Play. */
    fun openInPlay(context: Context, c: Candidate) {
        val q = Uri.encode(c.query ?: c.name)
        val market = if (c.pkg != null) "market://details?id=${c.pkg}" else "market://search?q=$q&c=apps"
        val web = if (c.pkg != null) "https://play.google.com/store/apps/details?id=${c.pkg}"
                  else "https://play.google.com/store/search?q=$q&c=apps"
        val flags = Intent.FLAG_ACTIVITY_NEW_TASK
        try { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(market)).addFlags(flags)) }
        catch (_: ActivityNotFoundException) { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(web)).addFlags(flags)) }
    }
}
