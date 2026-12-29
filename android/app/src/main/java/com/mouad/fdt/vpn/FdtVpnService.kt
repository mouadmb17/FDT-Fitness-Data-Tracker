package com.mouad.fdt.vpn

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import android.util.Log
import com.mouad.fdt.Fdt
import com.mouad.fdt.MainActivity
import com.mouad.fdt.R
import com.mouad.fdt.core.model.AppIdentity
import com.mouad.fdt.core.model.ConnectionRecord
import com.mouad.fdt.core.model.Finding
import com.mouad.fdt.core.model.HttpExchange
import com.mouad.fdt.core.model.Transport
import com.mouad.fdt.core.net.TcpNat
import com.mouad.fdt.core.net.TunEngine
import com.mouad.fdt.core.net.intToInet
import com.mouad.fdt.core.net.ipToString
import com.mouad.fdt.core.net.parseIp
import com.mouad.fdt.core.policy.BLOCK_CONFIDENCE
import com.mouad.fdt.core.proxy.ProxyEngine
import com.mouad.fdt.core.proxy.ProxyServer
import com.mouad.fdt.core.store.CaptureStore
import com.mouad.fdt.data.AppCatalog
import com.mouad.fdt.data.MonitorMode
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

/**
 * VPN local: no hay servidor remoto. Todo el tráfico de las apps elegidas entra por la interfaz
 * TUN, pasa por el proxy de esta app (inspección + reglas) y sale por la red real con sockets
 * protegidos.
 */
class FdtVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.mouad.fdt.START"
        const val ACTION_STOP = "com.mouad.fdt.STOP"
        private const val TAG = "FdtVpn"
        private const val TUN_IP = "10.120.0.1"
        private const val FAKE_DNS = "10.120.0.2"
        private const val NOTIF_ID = 1

        private val _running = MutableStateFlow(false)
        val running: StateFlow<Boolean> = _running
        private val _lastError = MutableStateFlow<String?>(null)
        val lastError: StateFlow<String?> = _lastError
        @Volatile var monitoredPackages: Set<String>? = null
            private set

        fun start(context: Context) {
            context.startForegroundService(Intent(context, FdtVpnService::class.java).setAction(ACTION_START))
        }

        fun stop(context: Context) {
            context.startService(Intent(context, FdtVpnService::class.java).setAction(ACTION_STOP))
        }
    }

    private var tunFd: ParcelFileDescriptor? = null
    private var tunEngine: TunEngine? = null
    private var proxyServer: ProxyServer? = null
    private var proxyEngine: ProxyEngine? = null
    private var tunThread: Thread? = null
    private val notified = ConcurrentHashMap<String, Long>()

    private val listener = object : CaptureStore.Listener {
        override fun onExchange(ex: HttpExchange) {
            val strong = ex.findings.filter { it.confidence >= BLOCK_CONFIDENCE }
            if (strong.isEmpty()) return
            if (!ex.isCleartext && ex.blockedReason == null && !Fdt.settings.notifyDecrypted) return
            notifyFinding(ex.app, ex.host, strong, ex.transport, ex.blockedReason)
        }

        override fun onStreamFindings(conn: ConnectionRecord, findings: List<Finding>) {
            val strong = findings.filter { it.confidence >= BLOCK_CONFIDENCE }
            if (strong.isNotEmpty()) notifyFinding(conn.app, conn.displayHost, strong, conn.transport, null)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> { stopCapture(); stopSelf(); return START_NOT_STICKY }
            else -> {
                goForeground()
                if (tunFd == null) Thread({ startCapture() }, "fdt-start").start()
            }
        }
        return START_STICKY
    }

    private fun goForeground() {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 1, Intent(this, FdtVpnService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE)
        val n = Notification.Builder(this, Fdt.CHANNEL_SERVICE)
            .setSmallIcon(R.drawable.ic_stat_fdt)
            .setContentTitle("FDT está inspeccionando el tráfico")
            .setContentText("Las apps pasan por el proxy local antes de salir a Internet")
            .setContentIntent(open)
            .addAction(Notification.Action.Builder(null, "Detener", stop).build())
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(NOTIF_ID, n)
    }

    private fun startCapture() {
        try {
            _lastError.value = null
            Fdt.settings.applyTo(Fdt.policy, Fdt.detector)
            val cm = getSystemService(ConnectivityManager::class.java)
            // DNS real de la red actual (antes de que la VPN se ponga delante).
            val custom = Fdt.settings.customDns.split(',', ' ', '\n').mapNotNull { s -> s.trim().takeIf { it.isNotEmpty() }?.let { runCatching { InetAddress.getByName(it) }.getOrNull() } }
            val systemDns = cm.activeNetwork?.let { cm.getLinkProperties(it)?.dnsServers }.orEmpty().filterIsInstance<Inet4Address>()
            val upstreamDns = (custom + systemDns + listOf(InetAddress.getByName("1.1.1.1"), InetAddress.getByName("8.8.8.8"))).distinct()

            val builder = Builder()
                .setSession("FDT Fitness Data Tracker")
                .setMtu(1500)
                .addAddress(TUN_IP, 32)
                .addRoute("0.0.0.0", 0)
                // IPv6: se captura y se descarta (y el DNS no devuelve AAAA) para que nada salga sin pasar por el proxy.
                .addAddress("fd00:fd7:fd7::1", 128)
                .addRoute("::", 0)
                .addDnsServer(FAKE_DNS)
                .setBlocking(true)
                .setMetered(false)
                .setConfigureIntent(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))

            val monitored: Set<String>? = when (Fdt.settings.monitorMode) {
                MonitorMode.TODAS -> null
                MonitorMode.FITNESS -> AppCatalog.loadInstalled(this).filter { it.isFitness }.map { it.packageName }.toSet()
                MonitorMode.SELECCIONADAS -> Fdt.settings.selectedPackages
            }
            if (monitored != null) {
                // Nuestra propia app TIENE que estar dentro: las respuestas del proxy vuelven por la TUN.
                builder.addAllowedApplication(packageName)
                monitored.forEach { pkg -> runCatching { builder.addAllowedApplication(pkg) } }
            }
            monitoredPackages = monitored

            val fd = builder.establish() ?: throw IllegalStateException("No se pudo crear la VPN (¿permiso revocado?)")
            tunFd = fd
            val tunIp = parseIp(TUN_IP)
            val nat = TcpNat(tunIp, 0)
            val tunAddr = InetAddress.getByName(TUN_IP)

            val engine = ProxyEngine(
                store = Fdt.store,
                policy = Fdt.policy,
                detector = Fdt.detector,
                dnsCache = Fdt.dnsCache,
                protector = { s -> protect(s) },
                resolver = { cport, rip, rport -> resolveApp(cm, tunAddr, cport, rip, rport) },
                // La CA siempre se carga; descifrar o no lo decide policy.mitmEnabled (se puede cambiar en caliente).
                ca = Fdt.ca(),
            )
            proxyEngine = engine
            // DNS por TCP (respuestas grandes) dirigido al DNS falso -> al DNS real.
            val fakeDns = parseIp(FAKE_DNS)
            engine.dialer = { ip, port ->
                if (ip == fakeDns) InetSocketAddress(upstreamDns.first(), port) else InetSocketAddress(intToInet(ip), port)
            }

            // La IP de la TUN puede tardar unos ms en estar disponible para bind().
            var server: ProxyServer? = null
            for (i in 0 until 50) {
                server = runCatching { ProxyServer(tunAddr, nat, engine) }.getOrNull()
                if (server != null) break
                Thread.sleep(100)
            }
            server ?: throw IllegalStateException("No se pudo abrir el proxy local en $TUN_IP")
            nat.proxyPort = server.port
            server.start()
            proxyServer = server

            val tun = TunEngine(
                tunIn = FileInputStream(fd.fileDescriptor),
                tunOut = FileOutputStream(fd.fileDescriptor),
                tunIp = tunIp,
                fakeDnsIp = parseIp(FAKE_DNS),
                upstreamDns = upstreamDns,
                nat = nat,
                dnsCache = Fdt.dnsCache,
                protectUdp = { s -> protect(s) },
                onUdpFlow = { sport, dip, dport ->
                    val app = resolveUdp(cm, tunAddr, sport, dip, dport)
                    Fdt.store.newConnection(app, ipToString(dip), dport, "UDP").also { it.transport = Transport.UDP; it.host = Fdt.dnsCache.get(dip) }
                },
            )
            tunEngine = tun
            Fdt.store.addListener(listener)
            tunThread = Thread({ tun.run() }, "fdt-tun").apply { start() }
            _running.value = true
            Log.i(TAG, "Captura iniciada: proxy en $TUN_IP:${server.port}, DNS $upstreamDns, apps=${monitored?.size ?: "todas"}")
        } catch (e: Exception) {
            Log.e(TAG, "Error al iniciar", e)
            _lastError.value = e.message ?: e.toString()
            stopCapture()
            stopSelf()
        }
    }

    private fun resolveApp(cm: ConnectivityManager, tunAddr: InetAddress, cport: Int, rip: Int, rport: Int): AppIdentity = try {
        val uid = cm.getConnectionOwnerUid(OsConstants.IPPROTO_TCP, InetSocketAddress(tunAddr, cport), InetSocketAddress(intToInet(rip), rport))
        AppCatalog.identityForUid(this, uid)
    } catch (_: Exception) { AppIdentity.UNKNOWN }

    private fun resolveUdp(cm: ConnectivityManager, tunAddr: InetAddress, sport: Int, rip: Int, rport: Int): AppIdentity = try {
        val uid = cm.getConnectionOwnerUid(OsConstants.IPPROTO_UDP, InetSocketAddress(tunAddr, sport), InetSocketAddress(intToInet(rip), rport))
        AppCatalog.identityForUid(this, uid)
    } catch (_: Exception) { AppIdentity.UNKNOWN }

    private fun notifyFinding(app: AppIdentity, host: String, findings: List<Finding>, transport: Transport, blocked: String?) {
        if (!Fdt.settings.notifyFindings) return
        val cats = findings.map { it.category.label }.distinct()
        val key = "${app.packageName}|$host|${cats.sorted()}|${blocked != null}"
        val now = System.currentTimeMillis()
        if ((notified[key] ?: 0L) > now - 60_000) return
        notified[key] = now
        val title = if (blocked != null) "Bloqueado: ${app.label} → $host" else when (transport) {
            Transport.HTTP, Transport.TCP_EN_CLARO -> "${app.label} envía datos SIN CIFRAR"
            else -> "${app.label} envía datos personales"
        }
        val text = "${cats.joinToString(", ")} → $host (${transport.label})"
        val open = PendingIntent.getActivity(this, 2, Intent(this, MainActivity::class.java).putExtra("tab", "hallazgos"), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val n = Notification.Builder(this, Fdt.CHANNEL_FINDINGS)
            .setSmallIcon(R.drawable.ic_stat_fdt)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text + "\n" + findings.take(5).joinToString("\n") { "• ${it.key}: ${it.reason}" }))
            .setContentIntent(open)
            .setAutoCancel(true)
            .build()
        getSystemService(NotificationManager::class.java).notify(key.hashCode(), n)
    }

    private fun stopCapture() {
        _running.value = false
        Fdt.store.removeListener(listener)
        tunEngine?.stop(); tunEngine = null
        proxyServer?.stop(); proxyServer = null
        runCatching { tunFd?.close() }; tunFd = null
        tunThread?.interrupt(); tunThread = null
        proxyEngine?.let { e -> Thread { runCatching { e.shutdown() } }.start() }; proxyEngine = null
        monitoredPackages = null
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onRevoke() {
        stopCapture()
        stopSelf()
    }

    override fun onDestroy() {
        stopCapture()
        super.onDestroy()
    }
}
