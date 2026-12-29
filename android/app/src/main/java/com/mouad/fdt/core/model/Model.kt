package com.mouad.fdt.core.model

import java.util.concurrent.atomic.AtomicLong

data class AppIdentity(val uid: Int, val packageName: String, val label: String) {
    companion object {
        val UNKNOWN = AppIdentity(-1, "desconocida", "App desconocida")
    }
}

/** Cómo viaja (y cuánto vemos de) una conexión. */
enum class Transport(val label: String) {
    PENDIENTE("Analizando…"),
    HTTP("HTTP sin cifrar"),
    HTTPS_DESCIFRADO("HTTPS descifrado"),
    HTTPS_METADATOS("HTTPS (solo metadatos)"),
    HTTPS_NO_DESCIFRABLE("HTTPS (la app rechaza la CA)"),
    TCP_EN_CLARO("TCP sin cifrar (no HTTP)"),
    OTRO("Otro protocolo"),
    UDP("UDP"),
}

enum class PiiCategory(val label: String) {
    SALUD("Salud / medidas corporales"),
    IDENTIDAD("Identidad"),
    CONTACTO("Contacto"),
    UBICACION("Ubicación"),
    CREDENCIAL("Credenciales / sesión"),
    DISPOSITIVO("Identificador del dispositivo"),
    PROPIO("Tus datos (coincidencia exacta)"),
}

enum class FieldLocation(val label: String) { URL("URL"), QUERY("Query"), HEADER("Cabecera"), COOKIE("Cookie"), BODY("Cuerpo"), STREAM("Flujo TCP") }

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
    /** Cuerpo de la petición ya descomprimido (recortado a un máximo). */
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
