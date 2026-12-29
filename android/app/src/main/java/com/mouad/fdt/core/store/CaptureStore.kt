package com.mouad.fdt.core.store

import com.mouad.fdt.core.model.AppIdentity
import com.mouad.fdt.core.model.ConnectionRecord
import com.mouad.fdt.core.model.Finding
import com.mouad.fdt.core.model.HttpExchange
import com.mouad.fdt.core.model.Transport
import java.util.ArrayDeque
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong

data class AppStats(
    val app: AppIdentity,
    val connections: Int,
    val cleartextConnections: Int,
    val decryptedConnections: Int,
    val metadataOnlyConnections: Int,
    val httpRequests: Int,
    val findings: Int,
    val cleartextFindings: Int,
    val blocked: Int,
    val bytesUp: Long,
    val bytesDown: Long,
    val hosts: Set<String>,
    val lastSeen: Long,
)

/** Memoria de la sesión de captura (en RAM, con límite). Hilo-seguro. */
class CaptureStore(private val maxConnections: Int = 3000, private val maxExchanges: Int = 1500) {
    interface Listener {
        fun onExchange(ex: HttpExchange) {}
        fun onStreamFindings(conn: ConnectionRecord, findings: List<Finding>) {}
    }

    private val ids = AtomicLong()
    private val connections = ArrayDeque<ConnectionRecord>()
    private val exchanges = ArrayDeque<HttpExchange>()
    private val streamFindings = HashMap<Long, List<Finding>>()
    private val listeners = CopyOnWriteArrayList<Listener>()

    /** Cambia cada vez que hay algo nuevo; la UI lo sondea. */
    val revision = AtomicLong()

    fun addListener(l: Listener) { listeners += l }
    fun removeListener(l: Listener) { listeners -= l }
    fun touch() { revision.incrementAndGet() }

    fun newConnection(app: AppIdentity, dstIp: String, dstPort: Int, protocol: String = "TCP"): ConnectionRecord {
        val c = ConnectionRecord(ids.incrementAndGet(), System.currentTimeMillis(), app, dstIp, dstPort, protocol)
        synchronized(this) {
            connections.addLast(c)
            while (connections.size > maxConnections) {
                val old = connections.removeFirst()
                streamFindings.remove(old.id)
            }
        }
        touch()
        return c
    }

    fun addExchange(
        conn: ConnectionRecord, transport: Transport, method: String, url: String, host: String, version: String,
        headers: List<Pair<String, String>>, body: ByteArray, truncated: Boolean, bodySize: Long, findings: List<Finding>,
    ): HttpExchange {
        val ex = HttpExchange(
            ids.incrementAndGet(), conn.id, System.currentTimeMillis(), conn.app, transport, method, url, host, version,
            headers, body, truncated, bodySize, findings,
        )
        conn.findingCount += findings.size
        synchronized(this) {
            exchanges.addLast(ex)
            while (exchanges.size > maxExchanges) exchanges.removeFirst()
        }
        touch()
        listeners.forEach { runCatching { it.onExchange(ex) } }
        return ex
    }

    fun addStreamFindings(conn: ConnectionRecord, findings: List<Finding>) {
        if (findings.isEmpty()) return
        conn.findingCount += findings.size
        synchronized(this) { streamFindings[conn.id] = (streamFindings[conn.id] ?: emptyList()) + findings }
        touch()
        listeners.forEach { runCatching { it.onStreamFindings(conn, findings) } }
    }

    fun connectionsSnapshot(): List<ConnectionRecord> = synchronized(this) { connections.toList() }
    fun exchangesSnapshot(): List<HttpExchange> = synchronized(this) { exchanges.toList() }
    fun streamFindingsSnapshot(): Map<Long, List<Finding>> = synchronized(this) { HashMap(streamFindings) }
    fun connection(id: Long): ConnectionRecord? = synchronized(this) { connections.firstOrNull { it.id == id } }
    fun exchange(id: Long): HttpExchange? = synchronized(this) { exchanges.firstOrNull { it.id == id } }

    fun clear() {
        synchronized(this) { connections.clear(); exchanges.clear(); streamFindings.clear() }
        touch()
    }

    fun statsByApp(): Map<String, AppStats> {
        val conns = connectionsSnapshot()
        val exs = exchangesSnapshot()
        val sf = streamFindingsSnapshot()
        val exByPkg = exs.groupBy { it.app.packageName }
        return conns.groupBy { it.app.packageName }.mapValues { (pkg, list) ->
            val e = exByPkg[pkg].orEmpty()
            val streamF = list.sumOf { sf[it.id]?.size ?: 0 }
            AppStats(
                app = list.first().app,
                connections = list.size,
                cleartextConnections = list.count { it.transport == Transport.HTTP || it.transport == Transport.TCP_EN_CLARO },
                decryptedConnections = list.count { it.transport == Transport.HTTPS_DESCIFRADO },
                metadataOnlyConnections = list.count { it.transport == Transport.HTTPS_METADATOS || it.transport == Transport.HTTPS_NO_DESCIFRABLE },
                httpRequests = e.size,
                findings = e.sumOf { it.findings.size } + streamF,
                cleartextFindings = e.filter { it.isCleartext }.sumOf { it.findings.size } + streamF,
                blocked = list.count { it.blockedReason != null } + e.count { it.blockedReason != null },
                bytesUp = list.sumOf { it.bytesUp.get() },
                bytesDown = list.sumOf { it.bytesDown.get() },
                hosts = list.map { it.displayHost }.toSortedSet(),
                lastSeen = list.maxOf { it.startedAt },
            )
        }
    }
}
