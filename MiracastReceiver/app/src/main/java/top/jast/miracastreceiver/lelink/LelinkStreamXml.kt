package top.jast.miracastreceiver.lelink

import top.jast.miracastreceiver.airplay.handshake.PlistCodec

/** phase0 `GET /stream.xml` — width/height only (no happycast / encrypt hint). */
internal object LelinkStreamXml {
    fun bytes(width: Int, height: Int, refreshRate: Int = 60): ByteArray {
        val map = mapOf(
            "width" to width,
            "height" to height,
            "refreshRate" to refreshRate
        )
        return PlistCodec.encodeXml(map)
    }
}