package com.mouad.fdt.data

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri

/**
 * Apps worth testing with FDT: cheap bands, watches and scales with Chinese analytics SDKs, the same
 * profile as PICOOC. Not a list of culprits, just where to start. Install them from Google Play only.
 */
data class Candidate(val name: String, val kind: String, val why: String, val pkg: String? = null, val query: String? = null)

object Candidates {
    val list = listOf(
        // To test: recent history
        Candidate("SeTracker2", "GPS watches for kids", "Closes at launch in the emulator", "com.tgelec.setracker"),
        Candidate("VitaFit", "Budget scales", "TLS fixed? (2.8.2.7 rejects fake certs)", "com.vt.vitafit"),
        // To test: same profile, no known history
        Candidate("Runmefit", "Budget watches", "Not tested"),
        Candidate("QWatch Pro", "Budget watches", "Not tested"),
        Candidate("Kospet Fit", "Budget watches", "Not tested"),
        Candidate("Arboleaf", "Budget scales", "Not tested"),
        Candidate("eufy Life", "Scales", "Not tested"),
        Candidate("Beurer HealthManager Pro", "Blood pressure monitors", "Not tested"),
        Candidate("VitaDock+", "Blood pressure monitors (Medisana)", "Not tested"),
        // Already tested in the emulator
        Candidate("H Band", "Budget watches", "MobTech SDK over HTTP", "com.veepoo.hband"),
        Candidate("Feelfit", "Budget scales", "Update checks over HTTP", "com.qingniu.feelfit"),
        Candidate("FitCloudPro", "Budget watches", "Tested: all encrypted", "com.topstep.fitcloudpro"),
        Candidate("WearPro", "Budget watches", "Tested: encrypted", "com.dtno1.WearPro"),
        Candidate("FunDo Health", "Budget watches", "Tested: all encrypted", "com.cqkct.fundo.health"),
        Candidate("Da Fit", "Budget watches", "Tested: encrypted"),
        Candidate("Lefun Health", "Budget watches", "Tested: encrypted"),
        Candidate("GloryFit", "Budget watches", "Tested: encrypted"),
        Candidate("OKOK International", "Budget scales", "Needs an account", "com.chipsea.btcontrol.en"),
        // Could not be tested in the emulator
        Candidate("Yoho Sports", "Budget bands", "Not listed in the emulator"),
        Candidate("Zeroner Health Pro", "Budget bands", "Not listed in the emulator"),
        Candidate("HryFine", "Budget bands", "Closes in the emulator"),
        Candidate("Wearfit Pro", "Budget watches", "Not compatible", "com.wakeup.howear"),
        Candidate("FitPro", "Budget bands", "Not compatible"),
    )

    /** Opens the app page (when the package is known) or a Google Play search. */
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
