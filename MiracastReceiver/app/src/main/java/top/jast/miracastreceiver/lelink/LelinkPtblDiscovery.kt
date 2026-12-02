package top.jast.miracastreceiver.lelink

import org.json.JSONObject
import timber.log.Timber
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.SocketException
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Lebo LAN discovery on UDP 25353 (PTBL envelope).
 * Reply only to `type=search` on the **source port** of the query — never broadcast receiver to 25353.
 */
internal class LelinkPtblDiscovery(
    private val ip: String,
    private val controlPort: Int,
    private val mirrorPort: Int,
    private val deviceName: String,
    private val deviceMac: String,
    /** "0" = v1 plaintext mirror; "2" = v2 encrypted (match mDNS). */
    private val vv: String = "2"
) {
    private val running = AtomicBoolean(false)
    private var socket: DatagramSocket? = null
    private var thread: Thread? = null

    fun start() {
        if (running.getAndSet(true)) return
        thread = Thread({
            try {
                DatagramSocket(PORT).use { sock ->
                    socket = sock
                    sock.soTimeout = 2_000
                    Timber.i("Lelink PTBL listening udp/%d (vv=%s)", PORT, vv)
                    val buf = ByteArray(2048)
                    while (running.get()) {
                        val pkt = DatagramPacket(buf, buf.size)
                        try {
                            sock.receive(pkt)
                            replyIfSearch(pkt, sock)
                        } catch (_: java.net.SocketTimeoutException) {
                        } catch (e: Exception) {
                            if (running.get()) Timber.w(e, "Lelink PTBL receive failed")
                        }
                    }
                }
            } catch (e: SocketException) {
                Timber.w(e, "Lelink PTBL bind %d failed (port in use?)", PORT)
            } finally {
                running.set(false)
                socket = null
            }
        }, "lelink-ptbl").also { it.start() }
    }

    fun stop() {
        running.set(false)
        runCatching { socket?.close() }
        thread?.join(500)
        thread = null
    }

    private fun replyIfSearch(query: DatagramPacket, sock: DatagramSocket) {
        val text = query.data.decodeToString(0, query.length, throwOnInvalidSequence = false)
        if (!text.contains("magic-number:PTBL") || !text.contains("xor-key:0000")) return
        val jsonStart = text.indexOf('{')
        if (jsonStart < 0) return
        val req = runCatching { JSONObject(text.substring(jsonStart)) }.getOrNull() ?: return
        if (req.optString("type") != "search") return
        val body = buildResponse(req)
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        val reply = DatagramPacket(bytes, bytes.size, query.address, query.port)
        sock.send(reply)
        Timber.i(
            "Lelink PTBL reply → %s:%d (%dB) body=%s",
            query.address.hostAddress,
            query.port,
            bytes.size,
            body
        )
    }

    private fun buildResponse(search: JSONObject): String {
        val verReq = search.optString("ver", "31899")
        val verOut = if (verReq.length == 5 && !verReq.contains(".")) {
            "${verReq.take(1)}.${verReq.drop(1).take(2)}.${verReq.takeLast(2)}"
        } else {
            "3.18.99"
        }
        val portStr = controlPort.toString()
        val mirrorStr = mirrorPort.toString()
        val json = JSONObject().apply {
            put("type", "receiver")
            put("ip", ip)
            put("port", portStr)
            put("lelinkport", portStr)
            put("raop", portStr)
            put("airplay", portStr)
            put("remote", portStr)
            put("mirror", mirrorStr)
            put("devicename", deviceName)
            put("devicemac", deviceMac)
            put("ver", verOut)
            put("vv", vv)
            put("sign", search.optString("sign", ""))
            put("md5", search.optString("md5", ""))
        }
        return "magic-number:PTBL\r\nxor-key:0000\r\n$json"
    }

    companion object {
        const val PORT = 25353
    }
}