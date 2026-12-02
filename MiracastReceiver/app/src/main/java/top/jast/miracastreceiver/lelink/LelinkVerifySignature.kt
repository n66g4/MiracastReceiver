package top.jast.miracastreceiver.lelink

import org.bouncycastle.math.ec.rfc7748.X25519

/**
 * `FUN_00314f5c` 近似：SHA512 + 标准 X25519（**不满足**发端 `FUN_00315024`）。
 * 稳定路线移植清单：`rea_apk_work/protocol_evidence/lelink_curve314f5c_porting.md`
 */
internal object LelinkVerifySignature {

    fun sessionLayout128(
        peerSalt: ByteArray,
        peerPub: ByteArray,
        ourSalt: ByteArray,
        ourPub: ByteArray,
    ): ByteArray = ByteArray(128).also {
        System.arraycopy(peerSalt, 0, it, 0, 32)
        System.arraycopy(peerPub, 0, it, 32, 32)
        System.arraycopy(ourSalt, 0, it, 64, 32)
        System.arraycopy(ourPub, 0, it, 96, 32)
    }

    /** @param peerPubAt40 `session+0x40`（与 JNI pack 一致，一般为 peer X25519 公钥） */
    fun signaturePlain64(
        ourPriv: ByteArray,
        layout128: ByteArray,
        peerPubAt40: ByteArray,
    ): ByteArray {
        require(ourPriv.size == 32 && layout128.size == 128 && peerPubAt40.size == 32)
        val out = ByteArray(64)
        val h1 = LelinkCrypto.sha512(ourPriv, layout128)
        val first = ByteArray(32)
        X25519.scalarMultBase(clampX25519(h1), 0, first, 0)
        System.arraycopy(first, 0, out, 0, 32)
        val h2 = LelinkCrypto.sha512(first, peerPubAt40, layout128)
        val second = ByteArray(32)
        X25519.scalarMult(clampX25519(h2), 0, peerPubAt40, 0, second, 0)
        System.arraycopy(second, 0, out, 32, 32)
        return out
    }

    private fun clampX25519(hash: ByteArray): ByteArray {
        require(hash.size >= 32)
        return hash.copyOf(32).also { k ->
            k[0] = (k[0].toInt() and 0xf8).toByte()
            k[31] = (k[31].toInt() and 0x7f).toByte()
            k[31] = (k[31].toInt() or 0x40).toByte()
        }
    }
}