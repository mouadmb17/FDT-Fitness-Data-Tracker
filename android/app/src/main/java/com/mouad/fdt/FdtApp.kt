package com.mouad.fdt

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import com.mouad.fdt.core.inspect.PiiDetector
import com.mouad.fdt.core.net.DnsCache
import com.mouad.fdt.core.policy.Policy
import com.mouad.fdt.core.store.CaptureStore
import com.mouad.fdt.core.tls.CertAuthority
import com.mouad.fdt.data.AppCatalog
import com.mouad.fdt.data.Settings

/** Objetos compartidos por la UI y el servicio VPN (mismo proceso). */
object Fdt {
    val store = CaptureStore()
    val policy = Policy()
    val detector = PiiDetector()
    val dnsCache = DnsCache()
    lateinit var settings: Settings
    @Volatile private var caInstance: CertAuthority? = null
    lateinit var app: FdtApp

    /** La CA se crea la primera vez que se usa (generar la clave RSA tarda ~1 s). */
    fun ca(): CertAuthority = caInstance ?: synchronized(this) {
        caInstance ?: CertAuthority.loadOrCreate(app.filesDir).also { caInstance = it }
    }

    const val CHANNEL_SERVICE = "fdt_service"
    const val CHANNEL_FINDINGS = "fdt_findings"
}

class FdtApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Fdt.app = this
        Fdt.settings = Settings(this).also { it.applyTo(Fdt.policy, Fdt.detector) }
        AppCatalog.loadCatalog(this)
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(Fdt.CHANNEL_SERVICE, "Captura activa", NotificationManager.IMPORTANCE_LOW))
        nm.createNotificationChannel(NotificationChannel(Fdt.CHANNEL_FINDINGS, "Datos personales detectados", NotificationManager.IMPORTANCE_HIGH))
    }
}
