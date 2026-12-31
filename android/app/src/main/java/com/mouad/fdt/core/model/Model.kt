package com.mouad.fdt.core.model

import java.util.concurrent.atomic.AtomicLong

data class AppIdentity(val uid: Int, val packageName: String, val label: String) {
    companion object {
        val UNKNOWN = AppIdentity(-1, "unknown", "Unknown app")
    }
}

/** How a connection travels, and how much FDT can see of it. */
enum class Transport(val label: String) {
    PENDIENTE("Analyzing…"),
    HTTP("Unencrypted HTTP"),
    HTTPS_DESCIFRADO("HTTPS, decrypted"),
    HTTPS_METADATOS("HTTPS, metadata only"),
    HTTPS_NO_DESCIFRABLE("HTTPS, rejects fake certificate"),
    TCP_EN_CLARO("Unencrypted TCP (not HTTP)"),
    OTRO("Other protocol"),
    UDP("UDP"),
}

enum class PiiCategory(val label: String) {
    SALUD("Health and body measurements"),
    IDENTIDAD("Identity"),
    CONTACTO("Contact details"),
    UBICACION("Location"),
    CREDENCIAL("Credentials and session"),
    DISPOSITIVO("Device identifier"),
    PROPIO("Your data (exact match)"),
}

enum class FieldLocation(val label: String) { URL("URL"), QUERY("Query"), HEADER("Header"), COOKIE("Cookie"), BODY("Body"), STREAM("TCP stream") }

data class Finding(
    val category: PiiCategory,
    val key: String,
    val value: String,
    val location: FieldLocation,
    val reason: String,
    val confidence: Int,
)

class ConnectionRecord(
    val id: Long,
    val startedAt: Long,
    val app: AppIdentity,
    val dstIp: String,
    val dstPort: Int,
    val protocol: String = "TCP",
) {
    @Volatile var host: String? = null
    @Volatile var transport: Transport = Transport.PENDIENTE
    @Volatile var sni: String? = null
    @Volatile var alpn: String? = null
    @Volatile var endedAt: Long = 0
    @Volatile var blockedReason: String? = null
    @Volatile var note: String? = null
    @Volatile var findingCount: Int = 0
    val bytesUp = AtomicLong()
    val bytesDown = AtomicLong()

    val displayHost: String get() = host ?: dstIp
}

class HttpExchange(
    val id: Long,
    val connectionId: Long,
    val time: Long,
    val app: AppIdentity,
    val transport: Transport,
    val method: String,
    val url: String,
    val host: String,
    val httpVersion: String,
    val requestHeaders: List<Pair<String, String>>,
    /** Request body, already decompressed (capped at a maximum size). */
    val requestBody: ByteArray,
    val requestBodyTruncated: Boolean,
    val requestBodySize: Long,
    val findings: List<Finding>,
) {
    @Volatile var status: Int = 0
    @Volatile var statusText: String = ""
    @Volatile var responseHeaders: List<Pair<String, String>> = emptyList()
    @Volatile var responseBytes: Long = 0
    @Volatile var finishedAt: Long = 0
    @Volatile var blockedReason: String? = null

    val maxConfidence: Int get() = findings.maxOfOrNull { it.confidence } ?: 0
    val isCleartext: Boolean get() = transport == Transport.HTTP
    fun requestHeader(name: String) = requestHeaders.firstOrNull { it.first.equals(name, true) }?.second
}
