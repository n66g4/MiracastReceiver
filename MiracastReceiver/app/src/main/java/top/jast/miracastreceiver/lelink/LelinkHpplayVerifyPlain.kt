package top.jast.miracastreceiver.lelink

import android.content.Context

/**
 * verify 签名明文 **64B**（Ghidra `FUN_00314f5c` 语义；SO 内为曲线子树，见 `lelink_curve314f5c_porting.md`）。
 *
 * 优先级：native dlopen liblelink → 纯 Kotlin 曲线移植（未完成则返回 null）。
 */
internal object LelinkHpplayVerifyPlain {

    fun signaturePlain64(
        context: Context,
        material: LelinkHpplaySessionLayout.VerifyMaterial,
    ): ByteArray? {
        if (LelinkNativeVerify.isNativeActive()) {
            LelinkNativeVerify.signaturePlain64(
                context,
                material.ourPriv,
                material.shared,
                material.peerProof,
                material.peerSalt,
                material.peerPub,
                material.ourSalt,
                material.ourPub,
            )?.let { return it }
        }
        return impl314f5c(material)
    }

    /** 比特级 Kotlin 移植；未完成前返回 null。 */
    private fun impl314f5c(material: LelinkHpplaySessionLayout.VerifyMaterial): ByteArray? = null
}