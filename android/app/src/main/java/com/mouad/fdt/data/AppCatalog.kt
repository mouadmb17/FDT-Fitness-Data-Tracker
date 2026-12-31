package com.mouad.fdt.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import com.mouad.fdt.core.model.AppIdentity
import org.json.JSONArray
import java.util.concurrent.ConcurrentHashMap

/** An app with a public record of sending data without protection (shown on its page). */
data class KnownIssue(
    val title: String,
    val detail: String,
    val source: String,
    val kind: String = "HTTP_EN_CLARO",
    val year: Int = 0,
    val status: String = "Unknown",
    val url: String = "",
) {
    val kindLabel: String get() = when (kind) {
        "TLS_DEBIL" -> "Weak TLS validation"
        "TERCEROS_HTTP" -> "Data to third parties over HTTP"
        "OBSERVACION" -> "To verify"
        "CIFRADO_DEBIL" -> "Hard-coded encryption key"
        "CREDENCIALES" -> "Credentials inside the app"
        else -> "Unencrypted HTTP"
    }
    val isFixed: Boolean get() = status.startsWith("Fixed")
}

/** Catalog entry: matched by exact package name or by the app's visible name. */
data class CatalogEntry(val packages: Set<String>, val labelHints: List<String>, val issue: KnownIssue)

data class InstalledApp(
    val packageName: String,
    val label: String,
    val uid: Int,
    val isSystem: Boolean,
    val isFitness: Boolean,
    val fitnessReasons: List<String>,
    val versionName: String?,
    val knownIssue: KnownIssue?,
)

object AppCatalog {
    /** Own observations made with FDT (nothing published about them). */
    private val ownEntries = listOf(
        CatalogEntry(
            setOf("com.picooc.international", "com.picooc"), listOf("picooc"),
            KnownIssue(
                "PICOOC (smart scale)",
                "Seen with FDT in 4.3.0: its analytics (Sensors Data) go over HTTP to sensor.picooc-int.com:8106 with the account ID, " +
                    "the Android ID, every screen and feature used, IP address and country. The server does not answer and every retry resends the whole history. " +
                    "It also resolves its domains with unencrypted HTTPDNS (47.246.146.77/v2/d). Login and profile use HTTPS.",
                "Own observation with FDT (no CVE or public report)", kind = "OBSERVACION", year = 2026, status = "Seen in 4.3.0",
            ),
        ),
        CatalogEntry(
            setOf("com.qingniu.feelfit"), listOf("feelfit"),
            KnownIssue(
                "Feelfit (scale, Qingniu)",
                "Seen with FDT in 4.25.1, without an account: it checks for updates to its own code (hot reloading) and for new versions over HTTP at " +
                    "gw.runcobo.com/api/servlets/upgrade, with a signed Authorization header. If the patch were also downloaded over HTTP, " +
                    "someone on your network could inject code. The guest profile was not sent unencrypted.",
                "Own observation with FDT", kind = "OBSERVACION", year = 2026, status = "Seen in 4.25.1",
            ),
        ),
        CatalogEntry(
            setOf("com.veepoo.hband"), listOf("h band"),
            KnownIssue(
                "H Band (Veepoo watches)",
                "Seen with FDT without an account: the Chinese MobTech SDK sends HTTP requests to upc.zztfly.com, devc.zztfly.com and " +
                    "api-p1.mobsurl.com. The content is encrypted by the SDK itself (not readable), but anyone on your network can see that you use the app, " +
                    "its version and your Android version. It also asks for your skin tone to calibrate the sensor.",
                "Own observation with FDT", kind = "OBSERVACION", year = 2026, status = "Seen in 11.0.50",
            ),
        ),
    )

    @Volatile private var entries: List<CatalogEntry> = ownEntries
    private val matchedByPackage = ConcurrentHashMap<String, KnownIssue>()

    /**
     * Carga assets/catalogo_fdt.json (generado a partir de la investigación: CVE, avisos de CISA,
     * Citizen Lab, Trovent, Checkmarx...). Si falla, queda solo la entrada propia.
     */
    fun loadCatalog(context: Context) {
        val loaded = runCatching {
            val text = context.assets.open("catalogo_fdt.json").bufferedReader().use { it.readText() }
            val arr = JSONArray(text)
            (0 until arr.length()).map { i ->
                val o = arr.getJSONObject(i)
                CatalogEntry(
                    packages = o.optJSONArray("packages").strings().toSet(),
                    labelHints = o.optJSONArray("labelHints").strings().map { it.lowercase() }.filter { it.length >= 4 },
                    issue = KnownIssue(
                        title = o.optString("title"), detail = o.optString("detail"), source = o.optString("source"),
                        kind = o.optString("kind", "HTTP_EN_CLARO"), year = o.optInt("year"),
                        status = o.optString("status", "Unknown"), url = o.optString("url"),
                    ),
                )
            }
        }.getOrDefault(emptyList())
        entries = ownEntries + loaded
    }

    val catalog: List<CatalogEntry> get() = entries

    /** Busca antecedentes por paquete exacto y, si no, por el nombre visible. */
    fun issueFor(pkg: String, label: String?): KnownIssue? {
        matchedByPackage[pkg]?.let { return it }
        val l = label?.lowercase()
        val e = entries.firstOrNull { pkg in it.packages }
            ?: if (l != null) entries.firstOrNull { en -> en.labelHints.any { h -> wordMatch(l, h) } } else null
        return e?.issue?.also { matchedByPackage[pkg] = it }
    }

    fun knownIssueFor(pkg: String): KnownIssue? = issueFor(pkg, null)

    /** Coincidencia por palabra completa: «dario» no debe casar con «calendario». */
    internal fun wordMatch(text: String, hint: String): Boolean =
        Regex("(^|[^\\p{L}\\p{N}])" + Regex.escape(hint) + "($|[^\\p{L}\\p{N}])").containsMatchIn(text)

    private fun JSONArray?.strings(): List<String> = if (this == null) emptyList() else (0 until length()).mapNotNull { optString(it).takeIf { s -> s.isNotBlank() } }

    /** Palabras que casi siempre indican fitness/salud. */
    private val strongKeywords = listOf(
        "fitness", "fit.", ".fit", "health", "salud", "scale", "bascula", "báscula", "weight", "pedometer", "workout",
        "gym", "sleep", "heart", "diet", "calorie", "nutrition", "yoga", "strava", "garmin", "polar", "suunto",
        "withings", "fitbit", "picooc", "renpho", "zepp", "huami", "amazfit", "bmi", "glucose", "omron", "ihealth",
        "yunmai", "fitdays", "myfitnesspal", "runtastic", "peloton", "veryfit", "shealth", "vesync", "mifit", "hm.health",
    )
    /** Palabras que suman como pista pero no bastan solas. */
    private val weakKeywords = listOf("step", "run", "sport", "band", "watch", "wear", "body", "pressure", "pulse", "cycling", "eufy", "lefu", "nike", "adidas")

    private val fitnessPermissions = listOf(
        "android.permission.ACTIVITY_RECOGNITION", "android.permission.BODY_SENSORS",
        "android.permission.BODY_SENSORS_BACKGROUND", "com.google.android.gms.permission.ACTIVITY_RECOGNITION",
        "android.permission.health.", "com.samsung.android.health", "com.huawei.health.permission",
    )

    fun loadInstalled(context: Context): List<InstalledApp> {
        val pm = context.packageManager
        val pkgs: List<PackageInfo> = if (Build.VERSION.SDK_INT >= 33)
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        else @Suppress("DEPRECATION") pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        return pkgs.mapNotNull { pi ->
            val ai = pi.applicationInfo ?: return@mapNotNull null
            if (pi.packageName == context.packageName) return@mapNotNull null
            val label = ai.loadLabel(pm).toString()
            val isSystem = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0 && (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
            val reasons = ArrayList<String>()
            val perms = pi.requestedPermissions.orEmpty()
            fitnessPermissions.forEach { fp -> perms.firstOrNull { it.startsWith(fp) }?.let { reasons += "Requests permission ${it.substringAfterLast('.')}" } }
            val hay = (pi.packageName + " " + label).lowercase()
            val strong = strongKeywords.firstOrNull { hay.contains(it) }
            val weak = weakKeywords.firstOrNull { hay.contains(it) }
            (strong ?: weak)?.let { reasons += "Name or package contains \"${it.trim('.')}\"" }
            val known = issueFor(pi.packageName, label)
            if (known != null) reasons.add(0, "Known issue: ${known.title}")
            // Las apps del sistema sin interfaz no interesan salvo que sean claramente de salud.
            val launchable = pm.getLaunchIntentForPackage(pi.packageName) != null
            if (isSystem && !launchable && reasons.isEmpty()) return@mapNotNull null
            val hasPerm = reasons.any { it.startsWith("Requests permission") }
            // Apps preinstaladas (aunque estén actualizadas: Google, Play Services, Bienestar digital...)
            // piden permisos de actividad sin ser apps de salud: solo cuentan si su nombre lo indica.
            val preinstalled = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val fitness = known != null || (strong != null && launchable) || (hasPerm && !preinstalled && launchable)
            InstalledApp(pi.packageName, label, ai.uid, isSystem, fitness, reasons.distinct(), pi.versionName, known)
        }.sortedWith(compareByDescending<InstalledApp> { it.knownIssue != null }.thenByDescending { it.isFitness }.thenBy { it.label.lowercase() })
    }

    // --------------------------------------------------- uid -> app (para atribuir conexiones)

    private val byUid = ConcurrentHashMap<Int, AppIdentity>()

    fun identityForUid(context: Context, uid: Int): AppIdentity {
        if (uid < 0) return AppIdentity.UNKNOWN
        byUid[uid]?.let { return it }
        val pm = context.packageManager
        val id = when (uid) {
            Process.ROOT_UID -> AppIdentity(uid, "root", "System (root)")
            Process.SYSTEM_UID -> AppIdentity(uid, "android", "Android system")
            else -> {
                val pkgs = pm.getPackagesForUid(uid).orEmpty()
                val pkg = pkgs.firstOrNull()
                if (pkg == null) AppIdentity(uid, "uid:$uid", "UID $uid")
                else {
                    val label = runCatching { pm.getApplicationInfo(pkg, 0).loadLabel(pm).toString() }.getOrDefault(pkg)
                    AppIdentity(uid, pkg, if (pkgs.size > 1) "$label (+${pkgs.size - 1})" else label)
                }
            }
        }
        byUid[uid] = id
        return id
    }
}
