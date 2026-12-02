package top.jast.miracastreceiver.lelink

import android.content.Context
import android.net.wifi.WifiManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import timber.log.Timber
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.NetworkInterface
import java.net.SocketTimeoutException

/**
 * Raw mDNS for `_leboremote._tcp.`.
 *
 * Announcements use a dedicated send socket so they keep working even when another
 * service (Google Cast) already owns UDP 5353. Query replies are best-effort.
 */
internal class LelinkAdvertiser(
    context: Context,
    private val ip: String,
    private val port: Int,
    name: String,
    width: Int,
    height: Int,
    mac: String
) {
    private val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
    private val records = LelinkMdnsPacket(
        name = name,
        ip = ip,
        port = port,
        width = width,
        height = height,
        mac = mac,
        packageName = context.packageName
    )
    private val groupAddress = InetAddress.getByName("224.0.0.251")
    private val group = InetSocketAddress(groupAddress, 5353)
    private val lock = Any()
    private var scope: CoroutineScope? = null

    fun start() {
        if (scope != null) return
        val active = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        scope = active
        active.launch { announceLoop(active) }
        active.launch { queryLoop(active) }
    }

    fun stop() {
        val active: CoroutineScope?
        synchronized(lock) {
            active = scope
            scope = null
        }
        active?.launch(Dispatchers.IO) {
            runCatching {
                val goodbye = records.response(ttl = 0)
                DatagramSocket().use { sock ->
                    sock.send(DatagramPacket(goodbye, goodbye.size, group))
                }
            }
            active.cancel()
        } ?: return
    }

    private suspend fun announceLoop(active: CoroutineScope) {
        var multicastLock: WifiManager.MulticastLock? = null
        try {
            multicastLock = wifi?.createMulticastLock("lelink-mdns")?.apply {
                setReferenceCounted(false)
                acquire()
            }
            DatagramSocket().use { sock ->
                sock.broadcast = true
                fun announce(ttl: Int = 120) {
                    val packet = records.response(ttl)
                    sock.send(DatagramPacket(packet, packet.size, group))
                }
                announce()
                Timber.i("Lelink mDNS advertised on %s:%d as %s", ip, port, records.instance)
                // Burst so ColorOS browse caches refill quickly after resume.
                repeat(5) {
                    if (!active.isActive) return
                    delay(1_000)
                    announce()
                }
                while (active.isActive) {
                    delay(5_000)
                    announce()
                }
            }
        } catch (e: Exception) {
            if (active.isActive) Timber.w(e, "Lelink mDNS announce failed")
        } finally {
            multicastLock?.let { if (it.isHeld) it.release() }
        }
    }

    private suspend fun queryLoop(active: CoroutineScope) {
        val multicast = try {
            MulticastSocket(null).apply {
                reuseAddress = true
                bind(InetSocketAddress(5353))
                val network = NetworkInterface.getByInetAddress(InetAddress.getByName(ip))
                if (network != null) {
                    networkInterface = network
                    joinGroup(group, network)
                }
                soTimeout = 1_000
                timeToLive = 255
            }
        } catch (e: Exception) {
            Timber.w(e, "Lelink mDNS query socket unavailable (announce-only mode)")
            return
        }
        try {
            val buffer = ByteArray(9000)
            while (active.isActive) {
                val request = DatagramPacket(buffer, buffer.size)
                try {
                    multicast.receive(request)
                } catch (_: SocketTimeoutException) {
                    continue
                } catch (e: Exception) {
                    if (active.isActive) Timber.w(e, "Lelink mDNS receive error")
                    delay(500)
                    continue
                }
                val query = records.query(buffer.copyOf(request.length), request.port) ?: continue
                val response = records.response(query = query)
                val destination = if (query.unicast) request.socketAddress else group
                runCatching {
                    multicast.send(DatagramPacket(response, response.size, destination))
                }
            }
        } finally {
            multicast.close()
        }
    }
}
