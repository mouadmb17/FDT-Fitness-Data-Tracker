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

/** Una app con antecedentes públicos de enviar datos sin protección (para avisarte en su ficha). */
data class KnownIssue(
    val title: String,
    val detail: String,
    val source: String,
    val kind: String = "HTTP_EN_CLARO",
    val year: Int = 0,
    val status: String = "Desconocido",
    val url: String = "",
) {
    val kindLabel: String get() = when (kind) {
        "TLS_DEBIL" -> "Validación TLS débil"
        "TERCEROS_HTTP" -> "Datos a terceros por HTTP"
        "OBSERVACION" -> "Por verificar"
        else -> "HTTP sin cifrar"
    }
}

/** Entrada del catálogo: se reconoce por paquete exacto o por el nombre visible de la app. */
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
    /** Tu caso: no hay nada publicado sobre PICOOC, así que se marca como "por verificar". */
    private val ownEntries = listOf(
        CatalogEntry(
            setOf("com.picooc.international", "com.picooc"), listOf("picooc"),
            KnownIssue(
                "PICOOC (báscula inteligente)",
                "Visto con FDT en la 4.3.0: su analítica (Sensors Data) va por HTTP a sensor.picooc-int.com:8106 con el ID de cuenta, " +
                    "el Android ID, cada pantalla y función usada, IP y país; el servidor no responde y cada reintento reenvía todo el historial. " +
                    "También resuelve sus dominios por HTTPDNS en claro (47.246.146.77/v2/d). El login y el perfil van por HTTPS.",
                "Observación propia con FDT (sin CVE ni informe público)", kind = "OBSERVACION", year = 2026, status = "Visto en 4.3.0",
            ),
        ),
        CatalogEntry(
            setOf("com.qingniu.feelfit"), listOf("feelfit"),
            KnownIssue(
                "Feelfit (báscula, Qingniu)",
                "Visto con FDT en la 4.25.1, sin cuenta: comprueba actualizaciones de su propio código (hot reloading) y de versión por HTTP en " +
                    "gw.runcobo.com/api/servlets/upgrade, con una cabecera Authorization firmada. Si la descarga del parche también fuera por HTTP, " +
                    "alguien en tu red podría inyectar código. El perfil de invitado no salió en claro.",
                "Observación propia con FDT", kind = "OBSERVACION", year = 2026, status = "Visto en 4.25.1",
            ),
        ),
        CatalogEntry(
            setOf("com.veepoo.hband"), listOf("h band"),
            KnownIssue(
                "H Band (relojes Veepoo)",
                "Visto con FDT sin cuenta: el SDK chino MobTech manda peticiones por HTTP a upc.zztfly.com, devc.zztfly.com y " +
                    "api-p1.mobsurl.com. El contenido va cifrado por el propio SDK (no se lee), pero quien esté en tu red ve que usas la app, " +
                    "su versión y la de Android. Pide además el color de piel para calibrar el sensor.",
                "Observación propia con FDT", kind = "OBSERVACION", year = 2026, status = "Visto en 11.0.50",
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
                        status = o.optString("status", "Desconocido"), url = o.optString("url"),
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
            fitnessPermissions.forEach { fp -> perms.firstOrNull { it.startsWith(fp) }?.let { reasons += "Pide permiso ${it.substringAfterLast('.')}" } }
            val hay = (pi.packageName + " " + label).lowercase()
            val strong = strongKeywords.firstOrNull { hay.contains(it) }
            val weak = weakKeywords.firstOrNull { hay.contains(it) }
            (strong ?: weak)?.let { reasons += "Nombre/paquete contiene «${it.trim('.')}»" }
            val known = issueFor(pi.packageName, label)
            if (known != null) reasons.add(0, "Con antecedentes: ${known.title}")
            // Las apps del sistema sin interfaz no interesan salvo que sean claramente de salud.
            val launchable = pm.getLaunchIntentForPackage(pi.packageName) != null
            if (isSystem && !launchable && reasons.isEmpty()) return@mapNotNull null
            val hasPerm = reasons.any { it.startsWith("Pide permiso") }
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
            Process.ROOT_UID -> AppIdentity(uid, "root", "Sistema (root)")
            Process.SYSTEM_UID -> AppIdentity(uid, "android", "Sistema Android")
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
