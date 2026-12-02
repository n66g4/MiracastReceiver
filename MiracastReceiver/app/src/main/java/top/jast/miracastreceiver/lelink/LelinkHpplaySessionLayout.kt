package top.jast.miracastreceiver.lelink

/**
 * liblelink shake session 与 `17884` layout 对齐（见 `lelink_happycast5_verify.md`）。
 */
internal object LelinkHpplaySessionLayout {

    fun layout128(
        peerSalt: ByteArray,
        peerPub: ByteArray,
        ourSalt: ByteArray,
        ourPub: ByteArray,
    ): ByteArray = LelinkVerifySignature.sessionLayout128(peerSalt, peerPub, ourSalt, ourPub)

    /** 供日后 native / 纯 Kotlin `314f5c` 使用的最小字段集。 */
    data class VerifyMaterial(
        val ourPriv: ByteArray,
        val shared: ByteArray,
        /** 手机 verify type4：identity_enc32‖peerPub32，供 30769C a2。 */
        val peerProof: ByteArray,
        val peerSalt: ByteArray,
        val peerPub: ByteArray,
        val ourSalt: ByteArray,
        val ourPub: ByteArray,
    ) {
        val layout128: ByteArray
            get() = layout128(peerSalt, peerPub, ourSalt, ourPub)

        /** `314f5c` 的 param_4（session+0x40）。 */
        val peerPubAt40: ByteArray get() = peerPub.copyOf(32)

        /** `1769c` identity 绑定（session+0x60）。 */
        val peerPubAt60: ByteArray get() = peerPub.copyOf(32)
    }

    fun from(binary: LelinkBinarySession, peerPub: ByteArray, peerProof: ByteArray): VerifyMaterial? {
        if (peerProof.size < 64) return null
        val priv = binary.ourPriv ?: return null
        val shared = binary.shared ?: return null
        val ps = binary.peerSalt ?: return null
        val os = binary.ourSalt ?: return null
        val op = binary.ourPub ?: return null
        return VerifyMaterial(priv, shared, peerProof.copyOf(64), ps, peerPub, os, op)
    }
}