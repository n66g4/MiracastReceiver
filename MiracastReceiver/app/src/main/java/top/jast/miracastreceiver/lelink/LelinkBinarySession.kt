package top.jast.miracastreceiver.lelink

/** Per-TCP HappyCast5 ECDH state (ColorOS: connect / probe / mirror 多连接，各 socket 独立 verify×2). */
internal class LelinkBinarySession {
    val lock = Any()
    var verifyCount: Int = 0
    /** liblelink session+0x20，FUN_00314f5c 签名明文所需。 */
    var ourPriv: ByteArray? = null
    var shared: ByteArray? = null
    var ourPub: ByteArray? = null
    var peerPub: ByteArray? = null
    var ourSalt: ByteArray? = null
    var peerSalt: ByteArray? = null
    var altShared: ByteArray? = null
    var altPeerPub: ByteArray? = null
    var altPeerSalt: ByteArray? = null
    /** 对应 liblelink `session+0x120`（setup/identity 完成后为 1）。 */
    var setupComplete: Boolean = false
}