package com.mouad.fdt.core.tls

import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLEngineResult.HandshakeStatus
import javax.net.ssl.SSLException

/**
 * Convierte un [SSLEngine] en InputStream/OutputStream bloqueantes sobre flujos crudos.
 * Se usa para el lado "servidor falso" del MITM: así podemos meter delante los bytes del
 * ClientHello que ya leímos para sacar el SNI (cosa que SSLSocket no permite de forma portable).
 */
class SslEngineStream(private val engine: SSLEngine, private val rawIn: InputStream, private val rawOut: OutputStream) {
    private var netIn: ByteBuffer = ByteBuffer.allocate(engine.session.packetBufferSize)
    private var appIn: ByteBuffer = ByteBuffer.allocate(engine.session.applicationBufferSize)
    private var netOut: ByteBuffer = ByteBuffer.allocate(engine.session.packetBufferSize)
    private val readLock = Any()
    private val writeLock = Any()
    @Volatile private var inboundDone = false
    private val empty = ByteBuffer.allocate(0)

    fun handshake() {
        engine.beginHandshake()
        var hs = engine.handshakeStatus
        while (hs != HandshakeStatus.FINISHED && hs != HandshakeStatus.NOT_HANDSHAKING) {
            hs = when (hs) {
                HandshakeStatus.NEED_WRAP -> { wrapAndSend(empty); engine.handshakeStatus }
                HandshakeStatus.NEED_TASK -> { runTasks(); engine.handshakeStatus }
                else -> { // NEED_UNWRAP / NEED_UNWRAP_AGAIN
                    val r = synchronized(readLock) { unwrapOnce() } ?: throw EOFException("el cliente cerró durante el handshake")
                    if (r.status == SSLEngineResult.Status.CLOSED) throw SSLException("cerrado durante el handshake")
                    engine.handshakeStatus
                }
            }
        }
    }

    private fun runTasks() {
        while (true) { val t = engine.delegatedTask ?: break; t.run() }
    }

    /** Desencripta al menos un registro. null = EOF del socket. */
    private fun unwrapOnce(): SSLEngineResult? {
        while (true) {
            netIn.flip()
            val res = try { engine.unwrap(netIn, appIn) } finally { netIn.compact() }
            when (res.status!!) {
                SSLEngineResult.Status.OK -> {
                    if (res.handshakeStatus == HandshakeStatus.NEED_TASK) runTasks()
                    if (res.bytesConsumed() == 0 && res.bytesProduced() == 0 && res.handshakeStatus == HandshakeStatus.NEED_UNWRAP) {
                        if (!readNet()) return null
                        continue
                    }
                    return res
                }
                SSLEngineResult.Status.BUFFER_UNDERFLOW -> {
                    val need = engine.session.packetBufferSize
                    if (netIn.capacity() < need) netIn = grow(netIn, need)
                    if (!readNet()) return null
                }
                SSLEngineResult.Status.BUFFER_OVERFLOW -> appIn = grow(appIn, appIn.capacity() + engine.session.applicationBufferSize)
                SSLEngineResult.Status.CLOSED -> { inboundDone = true; return res }
            }
        }
    }

    private fun readNet(): Boolean {
        if (!netIn.hasRemaining()) netIn = grow(netIn, netIn.capacity() * 2)
        val n = rawIn.read(netIn.array(), netIn.arrayOffset() + netIn.position(), netIn.remaining())
        if (n < 0) return false
        netIn.position(netIn.position() + n)
        return true
    }

    private fun grow(b: ByteBuffer, size: Int): ByteBuffer {
        val n = ByteBuffer.allocate(maxOf(size, b.capacity()))
        b.flip(); n.put(b)
        return n
    }

    private fun wrapAndSend(src: ByteBuffer) = synchronized(writeLock) {
        do {
            netOut.clear()
            val res = engine.wrap(src, netOut)
            when (res.status!!) {
                SSLEngineResult.Status.BUFFER_OVERFLOW -> { netOut = ByteBuffer.allocate(netOut.capacity() * 2); continue }
                SSLEngineResult.Status.BUFFER_UNDERFLOW -> throw SSLException("underflow en wrap")
                else -> {}
            }
            netOut.flip()
            if (netOut.hasRemaining()) rawOut.write(netOut.array(), netOut.arrayOffset(), netOut.limit())
            if (res.handshakeStatus == HandshakeStatus.NEED_TASK) runTasks()
            if (res.status == SSLEngineResult.Status.CLOSED) break
        } while (src.hasRemaining())
        rawOut.flush()
    }

    val input: InputStream = object : InputStream() {
        override fun read(): Int {
            val b = ByteArray(1)
            return if (read(b, 0, 1) <= 0) -1 else b[0].toInt() and 0xff
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int = synchronized(readLock) {
            if (len == 0) return 0
            while (true) {
                appIn.flip()
                if (appIn.hasRemaining()) {
                    val n = minOf(len, appIn.remaining())
                    appIn.get(b, off, n)
                    appIn.compact()
                    return n
                }
                appIn.compact()
                if (inboundDone) return -1
                val res = try { unwrapOnce() } catch (e: SSLException) { throw IOException(e) } ?: run { inboundDone = true; return -1 }
                when (res.handshakeStatus) {
                    HandshakeStatus.NEED_WRAP -> wrapAndSend(empty) // KeyUpdate, close_notify...
                    HandshakeStatus.NEED_TASK -> runTasks()
                    else -> {}
                }
            }
            @Suppress("UNREACHABLE_CODE") -1
        }
    }

    val output: OutputStream = object : OutputStream() {
        override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)
        override fun write(b: ByteArray, off: Int, len: Int) { if (len > 0) wrapAndSend(ByteBuffer.wrap(b, off, len)) }
        override fun flush() = rawOut.flush()
        override fun close() {
            runCatching { engine.closeOutbound(); wrapAndSend(empty) }
        }
    }

    val applicationProtocol: String? get() = runCatching { engine.applicationProtocol }.getOrNull()
}
