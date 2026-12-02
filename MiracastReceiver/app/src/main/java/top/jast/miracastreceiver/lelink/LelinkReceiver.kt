package top.jast.miracastreceiver.lelink

import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.Looper
import top.jast.miracastreceiver.R
import top.jast.miracastreceiver.miracast.MiracastVideoRenderer
import top.jast.miracastreceiver.ui.PlayerActivity
import top.jast.miracastreceiver.utils.NetworkUtils
import timber.log.Timber
import top.jast.miracastreceiver.util.NetworkUtils as UtilNetworkUtils

/** Local Lelink sink for ColorOS / Lebo screen mirroring (experimental). */
class LelinkReceiver(
    private val context: Context,
    private val displayNameProvider: () -> String,
    private val mirrorWidth: Int,
    private val mirrorHeight: Int,
    private val onTakePlayback: () -> Unit = {}
) {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val store = LelinkPairingStore(context)
    private val pairing = LelinkHapPairing(store)
    private val renderer = MiracastVideoRenderer { PlayerActivity.lelinkSurface }
    private val mirror = LelinkMirrorStream(
        renderer,
        bindPort = DATA_PORT,
        streamWidth = mirrorWidth,
        streamHeight = mirrorHeight
    )
    private var control: LelinkControlServer? = null
    private var advertiser: LelinkAdvertiser? = null
    private var ptbl: LelinkPtblDiscovery? = null
    @Volatile private var started = false
    @Volatile private var playerStarted = false

    fun start() {
        if (started) return
        started = true
        val controlServer = LelinkControlServer(
            appContext = context.applicationContext,
            port = CONTROL_PORT,
            pairing = pairing,
            mirror = mirror,
            mirrorWidth = mirrorWidth,
            mirrorHeight = mirrorHeight,
            onMirrorSetup = { mainHandler.post { openPlayer() } }
        )
        control = controlServer
        try {
            controlServer.start()
        } catch (e: Exception) {
            started = false
            control = null
            Timber.e(e, "Lelink control/mirror start failed")
            throw e
        }
        startAdvertiser(displayNameProvider())
        Timber.i("Lelink receiver control=%d mirror-data=%d", CONTROL_PORT, mirror.localPort)
    }

    fun stop() {
        if (!started) return
        started = false
        playerStarted = false
        ptbl?.stop()
        ptbl = null
        advertiser?.stop()
        advertiser = null
        control?.stop()
        control = null
        Timber.i("Lelink receiver stopped")
    }

    fun updateDisplayName(name: String) {
        if (!started) return
        advertiser?.stop()
        advertiser = null
        startAdvertiser(name)
    }

    fun disconnectSender() {
        pairing.resetSessionFlags()
        if (playerStarted) {
            playerStarted = false
            context.sendBroadcast(Intent(PlayerActivity.ACTION_STOP).apply {
                setPackage(context.packageName)
                putExtra(PlayerActivity.EXTRA_SOURCE_TYPE, "LELINK")
            })
        }
    }

    fun onVideoSurfaceChanged() {
        // MiracastVideoRenderer picks up surface via provider on next frame.
    }

    private fun startAdvertiser(name: String) {
        ptbl?.stop()
        ptbl = null
        val ip = NetworkUtils.getLocalIpAddress(context) ?: run {
            Timber.w("Lelink mDNS skipped: no local IP")
            return
        }
        val adv = LelinkAdvertiser(
            context = context,
            ip = ip,
            port = CONTROL_PORT,
            name = name,
            width = mirrorWidth,
            height = mirrorHeight,
            mac = localMacHint()
        )
        advertiser = adv
        adv.start()
        ptbl = LelinkPtblDiscovery(
            ip = ip,
            controlPort = CONTROL_PORT,
            mirrorPort = mirror.localPort.takeIf { it > 0 } ?: DATA_PORT,
            deviceName = name,
            deviceMac = localMacHint()
        ).also { it.start() }
    }

    private fun openPlayer() {
        if (playerStarted) return
        playerStarted = true
        onTakePlayback()
        val intent = Intent(context, PlayerActivity::class.java).apply {
            putExtra(PlayerActivity.EXTRA_MEDIA_TITLE, context.getString(R.string.title_lelink_mirror))
            putExtra(PlayerActivity.EXTRA_IS_LELINK_MIRROR, true)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        context.startActivity(intent)
    }

    private fun localMacHint(): String = UtilNetworkUtils.getMacAddress()

    companion object {
        /** Matches Lebo default sink port when InParameters.port==0. */
        const val CONTROL_PORT = 52266
        /** Mirror TCP (phase0 + 0x80 frames); ColorOS PJZ110 targets :7300 after verify. */
        const val MIRROR_PORT = 7300
        const val DATA_PORT = MIRROR_PORT
    }
}
