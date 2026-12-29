package com.mouad.fdt.core.proxy

import com.mouad.fdt.core.net.TcpNat
import com.mouad.fdt.core.net.ipToInt
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket

/**
 * ServerSocket en la IP de la TUN. Todas las conexiones TCP de las apps acaban aquí gracias al
 * [TcpNat]; con la IP:puerto de origen recuperamos el destino real y se lo pasamos a [ProxyEngine].
 */
class ProxyServer(bindAddress: InetAddress, private val nat: TcpNat, private val engine: ProxyEngine) {
    private val server = ServerSocket().apply {
        reuseAddress = true
        bind(InetSocketAddress(bindAddress, 0), 1024)
    }
    val port: Int get() = server.localPort
    @Volatile private var running = true

    fun start(): Thread = Thread({
        while (running) {
            val s: Socket = try { server.accept() } catch (_: Exception) { if (!running) break else continue }
            val remoteIp = runCatching { ipToInt(s.inetAddress) }.getOrNull()
            val session = remoteIp?.let { nat.lookup(it, s.port) }
            if (session == null) { runCatching { s.close() }; continue }
            engine.pool.execute { engine.handle(s, session.remoteIp, session.remotePort, session.clientPort) }
        }
    }, "fdt-accept").apply { isDaemon = true; start() }

    fun stop() {
        running = false
        runCatching { server.close() }
    }
}
