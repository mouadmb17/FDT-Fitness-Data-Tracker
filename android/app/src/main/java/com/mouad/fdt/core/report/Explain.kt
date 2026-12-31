package com.mouad.fdt.core.report

import com.mouad.fdt.core.model.PiiCategory
import com.mouad.fdt.core.model.Transport

/**
 * Plain-language text for people who don't know networking: what each finding means and what each
 * kind of connection means. No Android dependencies, so it can be tested on the JVM.
 */
object Explain {

    /** What it means when this kind of data travels unencrypted. */
    fun cleartextRisk(c: PiiCategory): String = when (c) {
        PiiCategory.CREDENCIAL -> "Your password or session. Anyone on the same Wi-Fi can get into your account."
        PiiCategory.UBICACION -> "Where you are. Anyone watching your network can follow your movements."
        PiiCategory.SALUD -> "Body and health measurements, such as weight, heart rate or sleep."
        PiiCategory.CONTACTO -> "Your email or phone number. Enough to identify you or to send you spam."
        PiiCategory.IDENTIDAD -> "Data that identifies you, such as your name, age or sex."
        PiiCategory.DISPOSITIVO -> "An identifier of your phone. It lets others recognize you across sessions and apps."
        PiiCategory.PROPIO -> "Something you asked FDT to watch for."
    }

    /** What each kind of connection means, in one sentence. */
    fun transport(t: Transport): String = when (t) {
        Transport.HTTP -> "Not encrypted. Anyone on your network can read and change it."
        Transport.TCP_EN_CLARO -> "Not encrypted, although it is not web traffic. It can be read on your network."
        Transport.HTTPS_DESCIFRADO -> "Encrypted up to FDT, which opens it on your phone to show it to you."
        Transport.HTTPS_METADATOS -> "Encrypted. Only the server, the time and the size are visible."
        Transport.HTTPS_NO_DESCIFRABLE -> "Encrypted, and the app rejected FDT's certificate. That is a good sign."
        Transport.UDP -> "UDP datagrams, such as DNS or video. FDT does not look inside them."
        Transport.OTRO -> "A protocol FDT does not recognize."
        Transport.PENDIENTE -> "FDT is still analyzing it."
    }

    /** One short sentence that tells anyone what the app does with their data. */
    fun verdict(cleartext: Set<PiiCategory>, encrypted: Set<PiiCategory>, cleartextConnections: Int, tls: TlsVerdict?): String {
        val parts = mutableListOf<String>()
        if (cleartext.isNotEmpty()) parts += "sends " + humanList(bySeverity(cleartext).map { shortName(it) }) + " unencrypted"
        else if (cleartextConnections > 0) parts += "uses unencrypted connections, but FDT saw no personal data in them"
        if (tls == TlsVerdict.ACEPTA_CUALQUIERA) parts += "accepts fake certificates, so its HTTPS does not protect you"
        else if (tls == TlsVerdict.CONFIA_USUARIO) parts += "trusts certificates installed by the user"
        if (parts.isEmpty()) return if (encrypted.isNotEmpty()) "Sends personal data, but encrypted." else "Nothing worrying so far."
        return parts.joinToString("; ").replaceFirstChar { it.uppercase() } + "."
    }

    /** Most serious first: password, location, health... */
    private val severity = listOf(
        PiiCategory.CREDENCIAL, PiiCategory.UBICACION, PiiCategory.SALUD, PiiCategory.CONTACTO,
        PiiCategory.IDENTIDAD, PiiCategory.DISPOSITIVO, PiiCategory.PROPIO,
    )

    fun bySeverity(cats: Collection<PiiCategory>): List<PiiCategory> = cats.distinct().sortedBy { severity.indexOf(it) }

    fun shortName(c: PiiCategory): String = when (c) {
        PiiCategory.CREDENCIAL -> "your password or session"
        PiiCategory.UBICACION -> "your location"
        PiiCategory.SALUD -> "health data"
        PiiCategory.CONTACTO -> "your email or phone"
        PiiCategory.IDENTIDAD -> "identifying data"
        PiiCategory.DISPOSITIVO -> "phone identifiers"
        PiiCategory.PROPIO -> "something you watch for"
    }

    /** "a", "a and b", "a, b and c". */
    fun humanList(items: List<String>): String = when (items.size) {
        0 -> ""
        1 -> items[0]
        else -> items.dropLast(1).joinToString(", ") + " and " + items.last()
    }

    /** Terms used in the app, explained. */
    val glossary: List<Pair<String, String>> = listOf(
        "Unencrypted HTTP" to "The request travels as is. Anyone sharing your Wi-Fi, the router owner or your carrier can read and change it.",
        "HTTPS" to "The request travels encrypted. From outside, only the destination server, the time and the size are visible.",
        "HTTPS inspection" to "FDT sits in the middle with its own certificate to read HTTPS on your phone. It only works if the app accepts it.",
        "Accepts fake certificates" to "The app connects even when the certificate can't be trusted. Anyone on your network can then read its HTTPS as if it were not encrypted.",
        "Certificate pinning" to "The app only accepts its own server's certificate. This is a protection: FDT cannot read that traffic.",
        "SNI" to "The server name an app asks for when it opens an HTTPS connection. It is not encrypted, which is how FDT knows where traffic goes.",
        "Confidence" to "How sure FDT is that a field is personal data. Matches below the threshold are marked as uncertain.",
        "Block" to "FDT stops the request before it leaves the phone. The app may show an error or retry.",
    )
}
