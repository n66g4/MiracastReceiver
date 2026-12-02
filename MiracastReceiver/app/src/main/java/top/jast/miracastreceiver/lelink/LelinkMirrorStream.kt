package top.jast.miracastreceiver.lelink

import top.jast.miracastreceiver.miracast.MiracastVideoRenderer
import timber.log.Timber
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * TCP data-plane: phase0 HTTP (`GET /stream.xml` → `POST /stream`) then lelink v2 0x80 frames.
 */
internal class LelinkMirrorStream(
    private val renderer: MiracastVideoRenderer,
    private val bindPort: Int = 0,
    private val streamWidth: Int = 1920,
    private val streamHeight: Int = 1080,
    private val onClientConnected: () -> Unit = {},
    private val onClientGone: () -> Unit = {}
) {
    private val executor = Executors.newCachedThreadPool()
    private var server: ServerSocket? = null
    private val running = AtomicBoolean(false)
    @Volatile var localPort: Int = 0
        private set
    @Volatile private var videoKey: ByteArray? = null
    @Volatile private var videoIv: ByteArray? = null

    fun setEncryptKeys(key: ByteArray, iv: ByteArray) {
        videoKey = key.copyOf()
        videoIv = iv.copyOf()
        Timber.i("Lelink mirror encrypt keys installed key=%d iv=%d", key.size, iv.size)
    }

    fun start(): Int {
        if (running.getAndSet(true)) return localPort
        // bindPort<=0 → ephemeral; same as control → logical only (demux via control HTTP).
        if (bindPort > 0 && bindPort == LelinkReceiver.CONTROL_PORT) {
            localPort = bindPort
            Timber.i("Lelink mirror data-port=%d (shared with control)", localPort)
            return localPort
        }
        val ss = try {
            ServerSocket(bindPort)
        } catch (e: java.net.BindException) {
            // 投影仪上常有官方 HappyCast 占着 7300；退到临时端口，setup/verify 会回实际 Data-Port。
            Timber.w(e, "Lelink mirror bind %d failed, falling back to ephemeral", bindPort)
            ServerSocket(0)
        }
        server = ss
        localPort = ss.localPort
        executor.execute {
            Timber.i("Lelink mirror TCP listening on %d", localPort)
            while (running.get()) {
                try {
                    val client = ss.accept()
                    executor.execute { handleClient(client) }
                } catch (e: Exception) {
                    if (running.get()) Timber.w(e, "Lelink mirror accept failed")
                }
            }
        }
        return localPort
    }

    fun stop() {
        running.set(false)
        runCatching { server?.close() }
        server = null
        localPort = 0
        videoKey = null
        videoIv = null
        renderer.release()
    }

    private fun handleClient(socket: Socket) {
        socket.use { client ->
            try {
                client.tcpNoDelay = true
                val input = BufferedInputStream(client.getInputStream())
                val output = client.getOutputStream()
                if (!handshakePhase0(input, output)) {
                    Timber.w("Lelink stream phase0 failed from %s", client.inetAddress.hostAddress)
                    return
                }
                onClientConnected()
                Timber.i("Lelink stream phase0 done, demuxing 0x80 frames")
                demuxFrames(input)
            } catch (e: Exception) {
                Timber.w(e, "Lelink stream client error")
            } finally {
                onClientGone()
            }
        }
    }

    private fun handshakePhase0(input: InputStream, output: OutputStream): Boolean {
        // Accept GET /stream.xml then POST /stream (order may vary slightly).
        var sawGet = false
        var sawPost = false
        repeat(4) {
            if (sawGet && sawPost) return true
            val req = readHttpRequest(input) ?: return false
            val line = req.first
            Timber.d("Lelink stream HTTP: %s", line)
            when {
                line.startsWith("GET ", ignoreCase = true) -> {
                    val xml = LelinkStreamXml.bytes(streamWidth, streamHeight)
                    writeHttp(output, 200, "text/x-apple-plist+xml", xml)
                    sawGet = true
                }
                line.startsWith("POST ", ignoreCase = true) -> {
                    writeHttp(output, 200, "text/plain", ByteArray(0))
                    sawPost = true
                }
                else -> writeHttp(output, 404, "text/plain", ByteArray(0))
            }
        }
        return sawGet && sawPost
    }

    /** Continue demux on an already-open HTTP socket (control-port phase0). */
    fun demuxFrom(input: InputStream, label: String) {
        Timber.i("Lelink stream demux on %s", label)
        onClientConnected()
        try {
            demuxFrames(input)
        } finally {
            onClientGone()
        }
    }

    private fun demuxFrames(input: InputStream) {
        val buf = ByteArrayOutputStream()
        val tmp = ByteArray(64 * 1024)
        while (running.get()) {
            val n = input.read(tmp)
            if (n < 0) break
            if (n == 0) continue
            buf.write(tmp, 0, n)
            var data = buf.toByteArray()
            var offset = 0
            while (data.size - offset > 4) {
                val bb = ByteBuffer.wrap(data, offset, data.size - offset).order(ByteOrder.LITTLE_ENDIAN)
                val len = bb.int
                if (len < 0 || len > 0x300000) {
                    Timber.w("Lelink demux malformed len=%d", len)
                    return
                }
                val frameSize = len + 0x80
                if (data.size - offset < frameSize) break
                val type = data[offset + 4].toInt() and 0xff
                val payload = data.copyOfRange(offset + 0x80, offset + frameSize)
                when (type) {
                    0 -> onMedia(payload)
                    1 -> onCodec(payload)
                    else -> Timber.v("Lelink frame type=%d len=%d", type, len)
                }
                offset += frameSize
            }
            if (offset > 0) {
                val rem = data.copyOfRange(offset, data.size)
                buf.reset()
                buf.write(rem)
            }
        }
    }

    private fun onMedia(payload: ByteArray) {
        val annexB = toAnnexB(payload) ?: return
        renderer.onAccessUnit(annexB, 0L)
    }

    private fun onCodec(payload: ByteArray) {
        // Codec config often carries SPS/PPS; feed as access unit so renderer can capture them.
        val annexB = toAnnexB(payload) ?: payload
        renderer.onAccessUnit(annexB, 0L)
    }

    /** Accept Annex-B as-is, or convert length-prefixed AVCC. */
    private fun toAnnexB(payload: ByteArray): ByteArray? {
        if (payload.size < 4) return null
        if (payload[0] == 0.toByte() && payload[1] == 0.toByte() &&
            (payload[2] == 1.toByte() || (payload[2] == 0.toByte() && payload[3] == 1.toByte()))
        ) {
            return payload
        }
        val out = ByteArrayOutputStream()
        var i = 0
        while (i + 4 <= payload.size) {
            val naluLen = ByteBuffer.wrap(payload, i, 4).order(ByteOrder.BIG_ENDIAN).int
            i += 4
            if (naluLen <= 0 || i + naluLen > payload.size) {
                // Not AVCC — if it looks like raw NAL, prefix start code.
                return if (payload.isNotEmpty() && (payload[0].toInt() and 0x1f) in 1..12) {
                    byteArrayOf(0, 0, 0, 1) + payload
                } else null
            }
            out.write(byteArrayOf(0, 0, 0, 1))
            out.write(payload, i, naluLen)
            i += naluLen
        }
        return out.toByteArray().takeIf { it.isNotEmpty() }
    }

    private fun readHttpRequest(input: InputStream): Pair<String, ByteArray>? {
        val headerBuf = ByteArrayOutputStream()
        var prev = -1
        while (true) {
            val b = input.read()
            if (b < 0) return null
            headerBuf.write(b)
            if (prev == '\r'.code && b == '\n'.code) {
                val bytes = headerBuf.toByteArray()
                if (bytes.size >= 4 &&
                    bytes[bytes.size - 4] == '\r'.code.toByte() &&
                    bytes[bytes.size - 3] == '\n'.code.toByte() &&
                    bytes[bytes.size - 2] == '\r'.code.toByte() &&
                    bytes[bytes.size - 1] == '\n'.code.toByte()
                ) break
            }
            prev = b
            if (headerBuf.size() > 64 * 1024) return null
        }
        val text = headerBuf.toString(Charsets.ISO_8859_1.name())
        val lines = text.split("\r\n")
        val requestLine = lines.firstOrNull() ?: return null
        var contentLength = 0
        for (line in lines.drop(1)) {
            if (line.startsWith("Content-Length:", ignoreCase = true)) {
                contentLength = line.substringAfter(':').trim().toIntOrNull() ?: 0
            }
        }
        val body = if (contentLength > 0) {
            val b = ByteArray(contentLength)
            var off = 0
            while (off < contentLength) {
                val n = input.read(b, off, contentLength - off)
                if (n < 0) break
                off += n
            }
            b.copyOf(off)
        } else ByteArray(0)
        return requestLine to body
    }

    private fun writeHttp(output: OutputStream, code: Int, contentType: String, body: ByteArray) {
        val reason = when (code) {
            200 -> "OK"
            else -> "Error"
        }
        val head = "HTTP/1.1 $code $reason\r\n" +
            "Content-Type: $contentType\r\n" +
            "Content-Length: ${body.size}\r\n" +
            "Connection: keep-alive\r\n" +
            "Server: HappyCast5,0/500.0\r\n\r\n"
        output.write(head.toByteArray(Charsets.US_ASCII))
        if (body.isNotEmpty()) output.write(body)
        output.flush()
    }
}
