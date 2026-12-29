package com.mouad.fdt.ui

import android.app.Application
import android.content.BroadcastReceiver
import android.content.ContentValues
import android.content.Context
import android.content.IntentFilter
import android.content.Intent
import android.net.Uri
import android.provider.MediaStore
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.mouad.fdt.Fdt
import com.mouad.fdt.core.export.HarExport
import com.mouad.fdt.core.model.ConnectionRecord
import com.mouad.fdt.core.model.Finding
import com.mouad.fdt.core.model.HttpExchange
import com.mouad.fdt.core.store.AppStats
import com.mouad.fdt.data.AppCatalog
import com.mouad.fdt.data.InstalledApp
import com.mouad.fdt.data.Settings
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.security.KeyStore
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class CaptureSnapshot(
    val connections: List<ConnectionRecord> = emptyList(),
    val exchanges: List<HttpExchange> = emptyList(),
    val streamFindings: Map<Long, List<Finding>> = emptyMap(),
    val stats: Map<String, AppStats> = emptyMap(),
    val revision: Long = -1,
)

enum class CaStatus(val label: String) {
    NO_CREADA("aún no generado"),
    NO_INSTALADA("no instalado en el móvil"),
    SOLO_USUARIO("instalado solo como certificado de usuario, y las apps lo ignoran"),
    SISTEMA("instalado en el almacén del sistema"),
}

class MainViewModel(app: Application) : AndroidViewModel(app) {
    private val _snapshot = MutableStateFlow(CaptureSnapshot())
    val snapshot: StateFlow<CaptureSnapshot> = _snapshot
    private val _installed = MutableStateFlow<List<InstalledApp>>(emptyList())
    val installed: StateFlow<List<InstalledApp>> = _installed
    private val _loadingApps = MutableStateFlow(true)
    val loadingApps: StateFlow<Boolean> = _loadingApps
    /** Sube cada vez que cambian los ajustes, para refrescar la UI. */
    private val _settingsVersion = MutableStateFlow(0)
    val settingsVersion: StateFlow<Int> = _settingsVersion
    private val _caStatus = MutableStateFlow(CaStatus.NO_CREADA)
    val caStatus: StateFlow<CaStatus> = _caStatus
    private val _message = MutableStateFlow<String?>(null)
    val message: StateFlow<String?> = _message

    val settings: Settings get() = Fdt.settings

    private val packageReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) { reloadApps() }
    }

    init {
        viewModelScope.launch {
            var last = -2L
            while (true) {
                val r = Fdt.store.revision.get()
                if (r != last) {
                    last = r
                    _snapshot.value = withContext(Dispatchers.Default) {
                        CaptureSnapshot(
                            connections = Fdt.store.connectionsSnapshot().asReversed(),
                            exchanges = Fdt.store.exchangesSnapshot().asReversed(),
                            streamFindings = Fdt.store.streamFindingsSnapshot(),
                            stats = Fdt.store.statsByApp(),
                            revision = r,
                        )
                    }
                }
                delay(700)
            }
        }
        reloadApps()
        refreshCaStatus()
        // Recargar la lista cuando se instala, actualiza o desinstala una app con FDT abierto.
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addDataScheme("package")
        }
        if (android.os.Build.VERSION.SDK_INT >= 33) app.registerReceiver(packageReceiver, filter, Context.RECEIVER_EXPORTED)
        else @Suppress("UnspecifiedRegisterReceiverFlag") app.registerReceiver(packageReceiver, filter)
    }

    override fun onCleared() {
        runCatching { getApplication<Application>().unregisterReceiver(packageReceiver) }
        super.onCleared()
    }

    fun reloadApps() = viewModelScope.launch {
        _loadingApps.value = true
        _installed.value = withContext(Dispatchers.IO) { AppCatalog.loadInstalled(getApplication()) }
        _loadingApps.value = false
    }

    fun updateSettings(block: (Settings) -> Unit) {
        block(Fdt.settings)
        Fdt.settings.applyTo(Fdt.policy, Fdt.detector)
        _settingsVersion.value++
    }

    fun clearSession() { Fdt.store.clear() }

    private val _selfTest = MutableStateFlow<String?>(null)
    val selfTest: StateFlow<String?> = _selfTest

    /**
     * Autoprueba de extremo a extremo: esta app envía datos de salud FALSOS por HTTP sin cifrar
     * (httpbin.org, que los devuelve tal cual) y hace una petición HTTPS. Si la captura funciona,
     * aparecen en Tráfico y Hallazgos como si fueran de una app de fitness.
     */
    fun runSelfTest() = viewModelScope.launch(Dispatchers.IO) {
        if (!com.mouad.fdt.vpn.FdtVpnService.running.value) { _selfTest.value = "Inicia la captura antes de la autoprueba."; return@launch }
        _selfTest.value = "Enviando…"
        val body = """{"user":{"nickName":"Prueba FDT","email":"prueba@fdt.test","birthday":"1999-05-02","sex":1},""" +
            """"measure":{"weight":72.5,"bmi":23.1,"bodyFatRate":18.2,"heartRate":64},"loc":{"lat":41.3874,"lng":2.1686}}"""
        fun call(url: String, post: String?): String = try {
            val c = java.net.URL(url).openConnection() as java.net.HttpURLConnection
            c.connectTimeout = 10_000; c.readTimeout = 10_000
            if (post != null) {
                c.requestMethod = "POST"; c.doOutput = true
                c.setRequestProperty("Content-Type", "application/json")
                c.outputStream.use { it.write(post.toByteArray()) }
            }
            val code = c.responseCode
            runCatching { (if (code < 400) c.inputStream else c.errorStream)?.use { it.readBytes() } }
            c.disconnect()
            "$code"
        } catch (e: Exception) { e.javaClass.simpleName + (e.message?.let { ": $it" } ?: "") }
        val http = call("http://httpbin.org/post", body)
        val https = call("https://httpbin.org/get", null)
        _selfTest.value = "HTTP sin cifrar: $http. HTTPS: $https. Mira Tráfico y Hallazgos: deberían salir peso, IMC, email y ubicación de esta app."
    }
    fun consumeMessage() { _message.value = null }

    fun refreshCaStatus() = viewModelScope.launch(Dispatchers.IO) {
        val file = java.io.File(getApplication<Application>().filesDir, "fdt_ca_cert.der")
        if (!file.exists()) { _caStatus.value = CaStatus.NO_CREADA; return@launch }
        val ca = Fdt.ca().caCert
        _caStatus.value = runCatching {
            val ks = KeyStore.getInstance("AndroidCAStore").apply { load(null, null) }
            var status = CaStatus.NO_INSTALADA
            for (alias in ks.aliases()) {
                if (ks.getCertificate(alias) == ca) {
                    status = if (alias.startsWith("system:")) CaStatus.SISTEMA else if (status != CaStatus.SISTEMA) CaStatus.SOLO_USUARIO else status
                }
            }
            status
        }.getOrDefault(CaStatus.NO_INSTALADA)
    }

    /** Guarda la CA en Descargas como fdt-ca.crt (para instalarla y luego pasarla al sistema). */
    fun exportCa() = viewModelScope.launch(Dispatchers.IO) {
        val pem = Fdt.ca().caPem
        val uri = saveToDownloads("fdt-ca.crt", "application/x-x509-ca-cert", pem.toByteArray())
        _message.value = if (uri != null) "Guardado en Descargas/fdt-ca.crt" else "No se pudo guardar el certificado"
        refreshCaStatus()
    }

    fun caPem(): String = Fdt.ca().caPem
    fun caFingerprint(): String = Fdt.ca().fingerprintSha256

    /** Exporta las peticiones como HAR a Descargas y devuelve un Intent para compartirlo. */
    fun exportHar(includeValues: Boolean, onShare: (Intent) -> Unit) = viewModelScope.launch(Dispatchers.IO) {
        val ex = Fdt.store.exchangesSnapshot()
        val conns = Fdt.store.connectionsSnapshot()
        if (ex.isEmpty() && conns.isEmpty()) { _message.value = "No hay nada capturado todavía"; return@launch }
        val name = "fdt-" + SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date()) + ".har"
        val uri = saveToDownloads(name, "application/json", HarExport.toHar(ex, includeValues, conns).toByteArray())
        if (uri == null) { _message.value = "No se pudo guardar el HAR"; return@launch }
        _message.value = "Guardado en Descargas/$name (${ex.size} peticiones, ${conns.size} conexiones)"
        val share = Intent(Intent.ACTION_SEND).setType("application/json").putExtra(Intent.EXTRA_STREAM, uri)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        withContext(Dispatchers.Main) { onShare(Intent.createChooser(share, "Compartir captura HAR")) }
    }

    private fun saveToDownloads(name: String, mime: String, bytes: ByteArray): Uri? = runCatching {
        val resolver = getApplication<Application>().contentResolver
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, name)
            put(MediaStore.Downloads.MIME_TYPE, mime)
            put(MediaStore.Downloads.IS_PENDING, 1)
        }
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return null
        resolver.openOutputStream(uri)?.use { it.write(bytes) }
        values.clear(); values.put(MediaStore.Downloads.IS_PENDING, 0)
        resolver.update(uri, values, null, null)
        uri
    }.getOrNull()
}
