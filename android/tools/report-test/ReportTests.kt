import com.mouad.fdt.core.model.*
import com.mouad.fdt.core.report.*

fun check(cond: Boolean, msg: String) { if (!cond) { println("FALLO: $msg"); failures++ } else println("ok: $msg") }
var failures = 0

fun main() {
    val app = AppIdentity(10123, "com.ejemplo.pulsera", "Pulsera Demo")
    val c1 = ConnectionRecord(1, 1_000, app, "1.2.3.4", 8081).apply { host = "api.ejemplo.com"; transport = Transport.HTTP; bytesUp.set(1500) }
    val c2 = ConnectionRecord(2, 2_000, app, "5.6.7.8", 443).apply { host = "cdn.ejemplo.com"; transport = Transport.HTTPS_DESCIFRADO }
    val c3 = ConnectionRecord(3, 3_000, app, "9.9.9.9", 443).apply { host = "otra.com"; transport = Transport.HTTPS_METADATOS }
    val fPwd = Finding(PiiCategory.CREDENCIAL, "body.pwd", "Secreta123.", FieldLocation.BODY, "Campo pwd", 88)
    val fLat = Finding(PiiCategory.UBICACION, "lat", "37.4219983", FieldLocation.QUERY, "Campo lat", 63)
    val fLow = Finding(PiiCategory.IDENTIDAD, "x", "valor", FieldLocation.BODY, "dudoso", 20)
    val e1 = HttpExchange(1, 1, 1_100, app, Transport.HTTP, "POST", "http://api.ejemplo.com:8081/login", "api.ejemplo.com", "HTTP/1.1",
        listOf("Host" to "api.ejemplo.com"), "pwd=Secreta123.".toByteArray(), false, 15, listOf(fPwd, fLow)).apply { status = 200 }
    val e2 = HttpExchange(2, 1, 1_200, app, Transport.HTTP, "GET", "http://api.ejemplo.com:8081/tiempo?lat=37.4219983&lon=-122.084&appid=abc", "api.ejemplo.com", "HTTP/1.1",
        emptyList(), ByteArray(0), false, 0, listOf(fLat))

    // TLS
    check(TlsCheck.verdict(listOf(c1, c2), CaTrust.NO_INSTALADA) == TlsVerdict.ACEPTA_CUALQUIERA, "HTTPS descifrado sin CA instalada = acepta certificados falsos")
    check(TlsCheck.verdict(listOf(c1, c2), CaTrust.USUARIO) == TlsVerdict.CONFIA_USUARIO, "con CA de usuario = confía en certificados de usuario")
    check(TlsCheck.verdict(listOf(c1, c2), CaTrust.SISTEMA) == null, "con CA en el sistema no se concluye nada")
    check(TlsCheck.verdict(listOf(c1, c2), CaTrust.DESCONOCIDO) == null, "si no se sabe dónde está la CA, no se acusa")
    check(TlsCheck.verdict(listOf(c1, c3), CaTrust.NO_INSTALADA) == null, "sin HTTPS descifrado no hay veredicto")
    check(TlsCheck.acceptedHosts(listOf(c1, c2, c3)) == listOf("cdn.ejemplo.com"), "dominios aceptados")
    val c4 = ConnectionRecord(4, 4_000, app, "8.8.4.4", 443).apply { host = "seguro.com"; transport = Transport.HTTPS_NO_DESCIFRABLE }
    check(TlsCheck.rejectedHosts(listOf(c1, c2, c3, c4)) == listOf("seguro.com"), "dominios que rechazan la CA")

    // Explicaciones
    val v = Explain.verdict(setOf(PiiCategory.UBICACION, PiiCategory.CREDENCIAL), emptySet(), 1, TlsVerdict.ACEPTA_CUALQUIERA)
    println("   veredicto: $v")
    check(v.startsWith("Sends your password or session and your location unencrypted"), "veredicto: lo más grave primero y con mayúscula")
    check(v.contains("accepts fake certificates"), "veredicto menciona TLS")
    check(Explain.verdict(emptySet(), emptySet(), 0, null) == "Nothing worrying so far.", "veredicto vacío")
    check(Explain.verdict(emptySet(), setOf(PiiCategory.SALUD), 0, null) == "Sends personal data, but encrypted.", "veredicto solo cifrado")
    check(Explain.humanList(listOf("a", "b", "c")) == "a, b and c", "lista humana")
    PiiCategory.entries.forEach { check(Explain.cleartextRisk(it).isNotBlank(), "explicación de $it") }
    Transport.entries.forEach { check(Explain.transport(it).isNotBlank(), "explicación de $it") }

    // Informe
    check(AppReport.safeUrl("http://h/p?lat=1&lon=2") == "http://h/p?lat=…&lon=…", "URL sin valores de consulta")
    check(AppReport.safeUrl("http://h/p") == "http://h/p", "URL sin consulta intacta")
    val r = AppReport.build(AppReport.Input("Pulsera Demo", app.packageName, "1.0", listOf(c1, c2, c3), listOf(e1, e2), emptyList(),
        TlsVerdict.ACEPTA_CUALQUIERA, null, 50, now = 1_798_675_200_000))
    println(r)
    check(!r.contains("Secreta123"), "el informe no contiene la contraseña")
    check(!r.contains("37.4219983") && !r.contains("37."), "el informe no contiene ni un trozo de la latitud")
    check(!r.contains("appid=abc"), "el informe no contiene valores de consulta")
    check(r.contains("api.ejemplo.com:8081"), "el informe lista el destino sin cifrar")
    check(r.contains("field \"body.pwd\""), "el informe nombra el campo de la contraseña")
    check(!r.contains("field \"x\""), "el informe omite hallazgos de baja confianza")
    check(r.contains("Affected domains: cdn.ejemplo.com"), "el informe lista los dominios con TLS roto")
    check(r.contains("POST http://api.ejemplo.com:8081/login → 200"), "el informe lista la petición con su estado")
    println(if (failures == 0) "TODO OK" else "$failures FALLOS")
    if (failures > 0) kotlin.system.exitProcess(1)
}
