package com.mouad.fdt.core.inspect

import com.mouad.fdt.core.model.FieldLocation
import com.mouad.fdt.core.model.Finding
import com.mouad.fdt.core.model.PiiCategory
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.util.Base64
import kotlin.math.abs

/**
 * Un dato tuyo que quieres vigilar (email, nombre, peso...). Si aparece en el tráfico, aunque
 * sea codificado en base64 o como hash MD5/SHA, se marca con confianza alta.
 */
data class UserCanary(val label: String, val value: String, val numeric: Boolean = false)

/**
 * Detector heurístico de datos personales en peticiones HTTP (o flujos TCP en claro).
 * Combina: nombres de campo (ES/EN), patrones de valor (email, JWT, MAC, coordenadas...)
 * y coincidencias exactas con tus propios datos ([UserCanary]).
 */
class PiiDetector(@Volatile var canaries: List<UserCanary> = emptyList()) {

    private data class KeyRule(val category: PiiCategory, val label: String, val kind: Kind = Kind.ANY)
    private enum class Kind { NAME, ANY, WEIGHT, HEIGHT, BMI, PERCENT, HEART, EMAIL, PHONE, DATE, LAT, LON, SECRET, TOKEN, NUMBER, TEXT }

    // Claves que cuentan si son la clave entera (normalizada).
    private val fullKeys: Map<String, KeyRule> = buildMap {
        fun put(c: PiiCategory, label: String, kind: Kind, vararg k: String) = k.forEach { this[it] = KeyRule(c, label, kind) }
        put(PiiCategory.SALUD, "Peso", Kind.WEIGHT, "weight", "wt", "bodyweight", "peso", "kg", "weightkg", "mass", "bodymass")
        put(PiiCategory.SALUD, "Altura", Kind.HEIGHT, "height", "altura", "estatura", "stature", "heightcm")
        put(PiiCategory.SALUD, "IMC", Kind.BMI, "bmi", "imc")
        put(PiiCategory.SALUD, "Grasa corporal", Kind.PERCENT, "fat", "bodyfat", "fatrate", "bodyfatrate", "grasa", "pbf", "fatpercent", "visceralfat", "visceral", "subcutaneousfat")
        put(PiiCategory.SALUD, "Composición corporal", Kind.NUMBER, "muscle", "musclerate", "musclemass", "skeletalmuscle", "bone", "bonemass", "water", "waterrate", "bodywater", "protein", "proteinrate", "bmr", "metabolism", "metabolicage", "bodyage", "impedance", "resistance", "electrode", "lbm", "leanbodymass", "ffm", "waist", "hip", "chest")
        put(PiiCategory.SALUD, "Frecuencia cardiaca", Kind.HEART, "hr", "heartrate", "heartbeat", "bpm", "pulse", "pulso", "restinghr", "maxhr", "hrv")
        put(PiiCategory.SALUD, "Tensión / oxígeno / glucosa", Kind.NUMBER, "systolic", "diastolic", "sbp", "dbp", "bloodpressure", "spo2", "oxygen", "bloodoxygen", "glucose", "bloodsugar", "glucosa", "ecg", "temperature", "bodytemperature", "vo2max", "stress")
        put(PiiCategory.SALUD, "Actividad / sueño", Kind.NUMBER, "steps", "step", "stepcount", "pasos", "calorie", "calories", "kcal", "cal", "sleep", "sleeptime", "deepsleep", "lightsleep", "remsleep", "sleepscore", "activeminutes")
        put(PiiCategory.SALUD, "Salud reproductiva", Kind.ANY, "menstrual", "menstruation", "ovulation", "pregnancy", "pregnant", "lastperiod")
        put(PiiCategory.IDENTIDAD, "Nombre", Kind.NAME, "name", "username", "nickname", "nick", "firstname", "lastname", "fullname", "realname", "givenname", "familyname", "surname", "nombre", "apellido", "apellidos", "displayname")
        put(PiiCategory.IDENTIDAD, "Fecha de nacimiento / edad", Kind.DATE, "birthday", "birth", "birthdate", "dob", "dateofbirth", "fechanacimiento", "nacimiento", "age", "edad", "birthyear")
        put(PiiCategory.IDENTIDAD, "Sexo / género", Kind.ANY, "sex", "gender", "sexo", "genero")
        put(PiiCategory.IDENTIDAD, "Documento de identidad", Kind.TEXT, "idcard", "dni", "nif", "nie", "passport", "ssn")
        put(PiiCategory.CONTACTO, "Email", Kind.EMAIL, "email", "mail", "emailaddress", "useremail", "correo")
        put(PiiCategory.CONTACTO, "Teléfono", Kind.PHONE, "phone", "mobile", "tel", "telephone", "phonenumber", "mobilephone", "msisdn", "telefono", "movil", "cellphone")
        put(PiiCategory.CONTACTO, "Dirección", Kind.TEXT, "address", "street", "zipcode", "postcode", "postalcode", "direccion", "city")
        put(PiiCategory.UBICACION, "Latitud", Kind.LAT, "lat", "latitude", "latitud", "gpslat")
        put(PiiCategory.UBICACION, "Longitud", Kind.LON, "lng", "lon", "longitude", "longitud", "gpslng", "gpslon")
        put(PiiCategory.UBICACION, "Ubicación", Kind.ANY, "location", "gps", "geo", "coordinates", "coords", "latlng", "altitude", "ssid", "bssid", "wifissid")
        put(PiiCategory.CREDENCIAL, "Contraseña", Kind.SECRET, "password", "passwd", "pwd", "pass", "passcode", "contrasena", "userpassword", "newpassword", "oldpassword")
        put(PiiCategory.CREDENCIAL, "Token / sesión", Kind.TOKEN, "token", "accesstoken", "refreshtoken", "authtoken", "idtoken", "sessionid", "session", "sid", "sessionkey", "auth", "apikey", "secret", "clientsecret", "userkey", "pushtoken", "fcmtoken")
        put(PiiCategory.DISPOSITIVO, "Identificador de dispositivo", Kind.TEXT, "imei", "meid", "imsi", "iccid", "serial", "serialno", "serialnumber", "androidid", "deviceid", "udid", "gaid", "adid", "advertisingid", "idfa", "oaid", "mac", "macaddress", "wifimac", "btmac", "bluetoothmac", "deviceserial")
    }

    // Tokens que bastan aunque formen parte de una clave compuesta (bodyFatRate, user_weight...).
    private val tokenKeys = setOf(
        "weight", "bmi", "fat", "visceral", "muscle", "heartrate", "bpm", "systolic", "diastolic", "spo2", "glucose",
        "sleep", "steps", "calories", "kcal", "height", "birthday", "birthdate", "email", "phone", "mobile",
        "latitude", "longitude", "password", "passwd", "token", "imei", "macaddress", "androidid", "deviceid",
        "gender", "sex", "nickname", "firstname", "lastname", "impedance", "electrode", "metabolism",
    )

    // Claves demasiado genéricas: cuentan, pero con menos confianza.
    private val weakKeys = setOf(
        "name", "nick", "displayname", "mass", "kg", "cal", "step", "water", "bone", "hip", "chest", "resistance",
        "session", "sid", "auth", "secret", "geo", "location", "serial", "mac", "city", "address", "temperature",
        "stress", "oxygen", "age", "birth", "pass", "wt", "hr", "lat", "lon", "lng", "pulse", "fat",
    )

    private val ignoredHeaders = setOf(
        "host", "user-agent", "accept", "accept-encoding", "accept-language", "accept-charset", "connection",
        "content-length", "content-type", "content-encoding", "transfer-encoding", "cache-control", "pragma",
        "origin", "referer", "upgrade", "te", "keep-alive", "if-modified-since", "if-none-match", "range",
        "sec-fetch-mode", "sec-fetch-site", "sec-fetch-dest", "x-requested-with", "date", "expect", "priority",
    )

    private val emailRe = Regex("""[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}""")
    private val jwtRe = Regex("""eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}""")
    private val macRe = Regex("""\b[0-9A-Fa-f]{2}([:\-])[0-9A-Fa-f]{2}(\1[0-9A-Fa-f]{2}){4}\b""")
    private val phoneRe = Regex("""^\+?[0-9][0-9 \-]{6,17}[0-9]$""")
    private val e164Re = Regex("""^\+[1-9][0-9]{7,14}$""")
    private val coordPairRe = Regex("""(-?\d{1,2}\.\d{4,})\s*,\s*(-?\d{1,3}\.\d{4,})""")
    private val dateRe = Regex("""^(19[2-9]\d|20[0-2]\d)[-/.]?(0[1-9]|1[0-2])[-/.]?(0[1-9]|[12]\d|3[01])""")

    // ------------------------------------------------------------------ API

    fun analyzeRequest(
        method: String, target: String, headers: List<Pair<String, String>>, body: ByteArray, contentType: String?,
    ): List<Finding> {
        val out = Collector()
        // URL: ruta + query
        val path = target.substringBefore('?')
        val query = target.substringAfter('?', "")
        scanFreeText(decode(path), FieldLocation.URL, "ruta", out)
        if (query.isNotEmpty()) formPairs(query).forEach { (k, v) -> checkPair(k, v, FieldLocation.QUERY, out, 0) }
        // Cabeceras
        for ((name, value) in headers) {
            val ln = name.lowercase()
            when {
                ln == "authorization" || ln == "proxy-authorization" -> authHeader(name, value, out)
                ln == "cookie" -> value.split(';').forEach { c ->
                    val k = c.substringBefore('=').trim(); val v = c.substringAfter('=', "").trim()
                    if (k.isNotEmpty()) checkPair(k, v, FieldLocation.COOKIE, out, 0, cookie = true)
                }
                ln in ignoredHeaders -> {}
                else -> checkPair(name.removePrefix("X-").removePrefix("x-"), value, FieldLocation.HEADER, out, 0)
            }
        }
        // Cuerpo
        if (body.isNotEmpty()) analyzeBody(body, contentType, out)
        // Tus datos exactos
        canaryScan(target, headers, body, out)
        return out.result()
    }

    /** Para flujos TCP en claro que no son HTTP (protocolos propios de básculas, MQTT...). */
    fun analyzeStream(bytes: ByteArray): List<Finding> {
        val out = Collector()
        val text = printable(bytes) ?: return emptyList()
        val json = text.indexOfFirst { it == '{' || it == '[' }
        if (json >= 0) MiniJson.parseOrNull(text.substring(json).trim())?.let { walkJson(it, "", FieldLocation.STREAM, out, 0) }
        scanFreeText(text, FieldLocation.STREAM, "flujo", out)
        canaryScan("", emptyList(), bytes, out)
        return out.result()
    }

    // ------------------------------------------------------------- cuerpo

    private fun analyzeBody(body: ByteArray, contentType: String?, out: Collector) {
        val ct = contentType?.lowercase() ?: ""
        val text = String(body, Charsets.UTF_8)
        val trimmed = text.trimStart()
        when {
            ct.contains("json") || trimmed.startsWith("{") || trimmed.startsWith("[") -> {
                val j = MiniJson.parseOrNull(text.trim())
                if (j != null) walkJson(j, "", FieldLocation.BODY, out, 0) else scanFreeText(text, FieldLocation.BODY, "cuerpo", out)
            }
            ct.contains("x-www-form-urlencoded") || looksLikeForm(trimmed) ->
                formPairs(text.trim()).forEach { (k, v) -> checkPair(k, v, FieldLocation.BODY, out, 0) }
            ct.contains("multipart/form-data") -> multipart(text, ct, out)
            ct.contains("xml") || trimmed.startsWith("<") -> {
                Regex("""<([A-Za-z_][\w\-.:]*)[^>]*>([^<]{1,512})</\1>""").findAll(text).forEach {
                    checkPair(it.groupValues[1].substringAfter(':'), it.groupValues[2].trim(), FieldLocation.BODY, out, 0)
                }
                scanFreeText(text, FieldLocation.BODY, "cuerpo", out)
            }
            else -> printable(body)?.let { scanFreeText(it, FieldLocation.BODY, "cuerpo", out) }
        }
    }

    private fun multipart(text: String, ct: String, out: Collector) {
        val boundary = ct.substringAfter("boundary=", "").trim('"', ' ', ';').ifEmpty { return }
        for (part in text.split("--$boundary")) {
            val name = Regex("""name="([^"]+)"""").find(part)?.groupValues?.get(1) ?: continue
            if (part.contains("filename=")) continue
            val value = part.substringAfter("\r\n\r\n", "").removeSuffix("\r\n").take(4096)
            checkPair(name, value, FieldLocation.BODY, out, 0)
        }
    }

    private fun walkJson(v: Any?, path: String, loc: FieldLocation, out: Collector, depth: Int) {
        if (depth > 24) return
        when (v) {
            is Map<*, *> -> {
                // Patrón {"type":"weight","value":72.5} / {"key":"bmi","val":22}
                val nameField = listOf("key", "name", "type", "field", "metric", "datatype", "item").firstNotNullOfOrNull { f ->
                    v.entries.firstOrNull { (it.key as? String)?.lowercase() == f && it.value is String }?.value as? String
                }
                val valueField = listOf("value", "val", "data", "v", "num").firstNotNullOfOrNull { f ->
                    v.entries.firstOrNull { (it.key as? String)?.lowercase() == f && (it.value is Number || it.value is String) }?.value
                }
                if (nameField != null && valueField != null) checkPair("$path.$nameField".trimStart('.'), valueField.toString(), loc, out, depth)
                for ((k, child) in v) {
                    val key = k.toString()
                    val p = if (path.isEmpty()) key else "$path.$key"
                    if (child is Map<*, *> || child is List<*>) walkJson(child, p, loc, out, depth + 1)
                    else checkPair(p, child?.toString() ?: "", loc, out, depth)
                }
            }
            is List<*> -> v.forEachIndexed { i, c ->
                if (c is Map<*, *> || c is List<*>) walkJson(c, "$path[$i]", loc, out, depth + 1)
                else checkPair("$path[$i]", c?.toString() ?: "", loc, out, depth)
            }
            else -> if (v != null) checkPair(path, v.toString(), loc, out, depth)
        }
    }

    // ------------------------------------------------------------- pares clave/valor

    private fun checkPair(fullKey: String, rawValue: String, loc: FieldLocation, out: Collector, depth: Int, cookie: Boolean = false) {
        val value = rawValue.trim()
        if (value.isEmpty() || value.equals("null", true) || value.equals("undefined", true)) return
        // Valores que son JSON/form anidados (muy típico: data="{...}")
        if (depth < 4 && value.length > 2) {
            if ((value.startsWith("{") && value.endsWith("}")) || (value.startsWith("[") && value.endsWith("]"))) {
                MiniJson.parseOrNull(value)?.let { walkJson(it, fullKey, loc, out, depth + 1); return }
            }
            // Base64 (a menudo de un gzip): así envían los eventos muchos SDK de analítica,
            // p. ej. Sensors Data con data_list=<base64(gzip(json))>.
            decodeOpaque(value)?.let { inner ->
                val j = MiniJson.parseOrNull(inner.trim())
                if (j != null) { walkJson(j, "$fullKey⟨base64⟩", loc, out, depth + 1); return }
                if (looksLikeForm(inner.trim())) { formPairs(inner.trim()).forEach { (k, v) -> checkPair("$fullKey⟨base64⟩.$k", v, loc, out, depth + 1) }; return }
            }
        }
        val lastKey = fullKey.substringAfterLast('.').substringBefore('[').ifEmpty { fullKey }
        val norm = normalize(lastKey)
        val rule = fullKeys[norm] ?: tokens(lastKey).firstNotNullOfOrNull { t -> if (t in tokenKeys) fullKeys[t] else null }
        if (rule != null && !isTrivial(value, rule.kind)) {
            val (plausible, why) = plausibility(rule.kind, value)
            if (plausible != false) {
                var conf = if (cookie) 55 else if (plausible == true) 88 else 65
                if (norm in weakKeys) conf -= 25
                out.add(Finding(rule.category, fullKey, value.take(512), loc, why ?: "Campo «$lastKey» (${rule.label})", conf))
            }
        }
        // Patrones del valor, se llame como se llame el campo.
        valuePatterns(fullKey, value, loc, out)
        // Números iguales a tus datos (peso, altura...).
        value.replace(',', '.').toDoubleOrNull()?.let { n ->
            for (c in canaries) if (c.numeric) {
                val t = c.value.replace(',', '.').toDoubleOrNull() ?: continue
                if (t == 0.0) continue
                val scales = doubleArrayOf(1.0, 10.0, 100.0, 1000.0)
                if (scales.any { abs(n - t * it) <= 0.05 * it } && abs(n) >= 1) {
                    out.add(Finding(PiiCategory.PROPIO, fullKey, value, loc, "Igual a tu ${c.label} (${c.value})", 92))
                }
            }
        }
    }

    private fun isTrivial(v: String, kind: Kind): Boolean {
        if (v == "0" || v == "0.0" || v == "[]" || v == "{}" || v == "-1") return true
        if (kind != Kind.ANY && kind != Kind.TEXT && (v == "true" || v == "false")) return true
        return false
    }

    /** true = encaja con el tipo, null = no se sabe, false = claramente no es eso. */
    private fun plausibility(kind: Kind, v: String): Pair<Boolean?, String?> {
        val n = v.replace(',', '.').toDoubleOrNull()
        return when (kind) {
            Kind.WEIGHT -> if (n == null) (null to null) else ((n in 2.0..400.0 || n in 2000.0..400000.0) to null)
            Kind.HEIGHT -> if (n == null) (null to null) else ((n in 40.0..250.0 || n in 0.4..2.5) to null)
            Kind.BMI -> if (n == null) (null to null) else ((n in 8.0..80.0) to null)
            Kind.PERCENT -> if (n == null) (null to null) else ((n in 0.5..80.0) to null)
            Kind.HEART -> if (n == null) (null to null) else ((n in 25.0..250.0) to null)
            Kind.EMAIL -> if (emailRe.matches(v)) (true to null) else (null to null)
            Kind.PHONE -> if (phoneRe.matches(v) && v.count { it.isDigit() } in 7..15) (true to null) else (false to null)
            Kind.DATE -> if (dateRe.containsMatchIn(v) || (n != null && n in 1.0..120.0) || (n != null && n in 1920.0..2025.0)) (true to null) else (null to null)
            Kind.LAT -> if (n == null) (null to null) else ((n in -90.0..90.0 && n != 0.0 && v.contains('.')) to null)
            Kind.LON -> if (n == null) (null to null) else ((n in -180.0..180.0 && n != 0.0 && v.contains('.')) to null)
            Kind.SECRET -> true to null
            Kind.TOKEN -> if (v.length >= 12) (true to null) else (false to null)
            Kind.NUMBER -> if (n == null) (null to null) else (true to null)
            Kind.TEXT -> if (v.length >= 2) (true to null) else (false to null)
            Kind.NAME -> if (Regex("""^[\p{L}][\p{L} .'\-]{1,48}$""").matches(v)) (true to null) else (false to null)
            Kind.ANY -> true to null
        }
    }

    private fun valuePatterns(key: String, v: String, loc: FieldLocation, out: Collector) {
        if (v.length > 4096) return
        emailRe.find(v)?.let { out.add(Finding(PiiCategory.CONTACTO, key, it.value, loc, "Dirección de email", 90)) }
        jwtRe.find(v)?.let { out.add(Finding(PiiCategory.CREDENCIAL, key, it.value, loc, "Token JWT", 82)) }
        macRe.find(v)?.let { m ->
            val mac = m.value.lowercase().replace('-', ':')
            if (mac != "00:00:00:00:00:00" && mac != "02:00:00:00:00:00" && mac != "ff:ff:ff:ff:ff:ff")
                out.add(Finding(PiiCategory.DISPOSITIVO, key, m.value, loc, "Dirección MAC", 72))
        }
        if (e164Re.matches(v.replace(" ", ""))) out.add(Finding(PiiCategory.CONTACTO, key, v, loc, "Número de teléfono", 72))
        coordPairRe.find(v)?.let { m ->
            val a = m.groupValues[1].toDouble(); val b = m.groupValues[2].toDouble()
            if (a in -90.0..90.0 && b in -180.0..180.0 && a != 0.0) out.add(Finding(PiiCategory.UBICACION, key, m.value, loc, "Par de coordenadas GPS", 75))
        }
    }

    private fun scanFreeText(text: String, loc: FieldLocation, key: String, out: Collector) {
        if (text.isEmpty()) return
        val t = if (text.length > 200_000) text.substring(0, 200_000) else text
        emailRe.findAll(t).take(20).forEach { out.add(Finding(PiiCategory.CONTACTO, key, it.value, loc, "Dirección de email", 85)) }
        jwtRe.findAll(t).take(5).forEach { out.add(Finding(PiiCategory.CREDENCIAL, key, it.value, loc, "Token JWT", 80)) }
        coordPairRe.findAll(t).take(5).forEach { m ->
            val a = m.groupValues[1].toDouble(); val b = m.groupValues[2].toDouble()
            if (a in -90.0..90.0 && b in -180.0..180.0 && a != 0.0) out.add(Finding(PiiCategory.UBICACION, key, m.value, loc, "Par de coordenadas GPS", 70))
        }
        // pares "clave=valor" o "clave: valor" sueltos en texto plano
        Regex("""(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]{1,40})\s*[=:]\s*"?([^\s"&,;}{]{1,128})""").findAll(t).take(200).forEach {
            val k = it.groupValues[1]
            if (fullKeys.containsKey(normalize(k))) checkPairKeyOnly(k, it.groupValues[2], loc, out)
        }
    }

    private fun checkPairKeyOnly(k: String, v: String, loc: FieldLocation, out: Collector) {
        val rule = fullKeys[normalize(k)] ?: return
        if (isTrivial(v, rule.kind)) return
        val (pl, _) = plausibility(rule.kind, v)
        if (pl == false) return
        out.add(Finding(rule.category, k, v, loc, "Campo «$k» (${rule.label})", if (pl == true) 80 else 60))
    }

    private fun authHeader(name: String, value: String, out: Collector) {
        val v = value.trim()
        when {
            v.startsWith("Basic ", true) -> {
                val dec = runCatching { String(Base64.getDecoder().decode(v.substring(6).trim()), Charsets.UTF_8) }.getOrNull()
                val user = dec?.substringBefore(':')
                out.add(Finding(PiiCategory.CREDENCIAL, name, v, FieldLocation.HEADER, "Usuario y contraseña (Basic)${if (user != null) ": $user" else ""}", 96))
            }
            v.startsWith("Bearer ", true) -> out.add(Finding(PiiCategory.CREDENCIAL, name, v, FieldLocation.HEADER, "Token de acceso (Bearer)", 86))
            v.isNotEmpty() -> out.add(Finding(PiiCategory.CREDENCIAL, name, v, FieldLocation.HEADER, "Cabecera de autenticación", 80))
        }
    }

    // ------------------------------------------------------------- tus datos

    private fun canaryScan(target: String, headers: List<Pair<String, String>>, body: ByteArray, out: Collector) {
        val texts = canaries.filter { !it.numeric && it.value.trim().length >= 3 }
        if (texts.isEmpty()) return
        val raw = buildString {
            append(target).append('\n').append(decode(target)).append('\n')
            headers.forEach { append(it.first).append(": ").append(it.second).append('\n') }
            append(String(body, Charsets.UTF_8))
        }
        val lower = raw.lowercase()
        for (c in texts) {
            val v = c.value.trim()
            val lv = v.lowercase()
            val hits = ArrayList<String>()
            if (lower.contains(lv)) hits += "en texto"
            else if (lower.contains(enc(v).lowercase())) hits += "codificado en URL"
            val b64 = Base64.getEncoder().encodeToString(v.toByteArray()).trimEnd('=')
            if (b64.length >= 6 && raw.contains(b64)) hits += "en base64"
            for ((alg, label) in listOf("MD5" to "hash MD5", "SHA-1" to "hash SHA-1", "SHA-256" to "hash SHA-256")) {
                if (lower.contains(hex(alg, lv)) || lower.contains(hex(alg, v))) hits += label
            }
            if (hits.isNotEmpty()) out.add(Finding(PiiCategory.PROPIO, c.label, v, FieldLocation.BODY, "Tu ${c.label} aparece ${hits.joinToString(", ")}", 97))
        }
    }

    // ------------------------------------------------------------- utilidades

    private class Collector {
        private val seen = HashSet<String>()
        private val list = ArrayList<Finding>()
        fun add(f: Finding) {
            if (list.size >= 80) return
            if (seen.add("${f.category}|${f.key}|${f.value}")) list += f
        }
        fun result(): List<Finding> = list.sortedByDescending { it.confidence }
    }

    private fun normalize(k: String) = k.lowercase().filter { it.isLetterOrDigit() }
        .replace("á", "a").replace("é", "e").replace("í", "i").replace("ó", "o").replace("ú", "u").replace("ñ", "n")

    private fun tokens(k: String): List<String> {
        val spaced = k.replace(Regex("([a-z0-9])([A-Z])"), "$1 $2").lowercase()
        val parts = spaced.split(Regex("[^a-z0-9]+")).filter { it.isNotEmpty() }
        // también pares consecutivos: "heart rate" -> "heartrate", "mac address" -> "macaddress"
        return parts + parts.zipWithNext { a, b -> a + b }
    }

    private fun looksLikeForm(s: String) = s.length < 100_000 && Regex("""^[\w.\-%\[\]]+=[^&]*(&[\w.\-%\[\]]+=[^&]*)*$""").matches(s.take(20_000))

    private fun formPairs(s: String): List<Pair<String, String>> = s.split('&').mapNotNull {
        if (it.isEmpty()) null else decode(it.substringBefore('=')) to decode(it.substringAfter('=', ""))
    }

    private fun decode(s: String): String = try { URLDecoder.decode(s, "UTF-8") } catch (_: Exception) { s }
    private fun enc(s: String): String = URLEncoder.encode(s, "UTF-8")

    private fun hex(alg: String, s: String): String =
        MessageDigest.getInstance(alg).digest(s.toByteArray()).joinToString("") { "%02x".format(it) }

    private val b64Re = Regex("""^[A-Za-z0-9+/_\-]{24,}={0,2}$""")

    /** Si el valor es base64 (opcionalmente de un gzip/deflate) y dentro hay texto, lo devuelve. */
    private fun decodeOpaque(v: String): String? {
        if (v.length < 24 || v.length > 2_000_000 || !b64Re.matches(v)) return null
        val raw = runCatching { Base64.getDecoder().decode(v) }.getOrNull()
            ?: runCatching { Base64.getUrlDecoder().decode(v) }.getOrNull() ?: return null
        val bytes = when {
            raw.size > 2 && raw[0] == 0x1f.toByte() && raw[1] == 0x8b.toByte() -> Http.decompress(raw, "gzip") ?: return null
            raw.size > 2 && raw[0] == 0x78.toByte() -> Http.decompress(raw, "deflate") ?: raw
            else -> raw
        }
        return printable(bytes)
    }

    private fun printable(b: ByteArray): String? {
        if (b.isEmpty()) return null
        val sample = minOf(b.size, 4096)
        var ok = 0
        for (i in 0 until sample) { val c = b[i].toInt() and 0xff; if (c == 9 || c == 10 || c == 13 || c in 32..126 || c >= 0xc2) ok++ }
        return if (ok * 100 / sample >= 85) String(b, Charsets.UTF_8) else null
    }

    companion object {
        fun mask(v: String): String {
            if (v.length <= 4) return "••••"
            val at = v.indexOf('@')
            if (at > 0) return v.take(minOf(2, at)) + "•••" + v.substring(at)
            if (v.length <= 8) return v.take(1) + "•••" + v.takeLast(1)
            return v.take(3) + "•••" + v.takeLast(2)
        }
    }
}
