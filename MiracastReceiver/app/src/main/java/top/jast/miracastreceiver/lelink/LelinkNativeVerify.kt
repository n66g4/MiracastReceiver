package top.jast.miracastreceiver.lelink

import android.content.Context
import timber.log.Timber

/**
 * arm32: dlopen 官方 [libhpplay_liblelink.so] 并调用 FUN_003178d4 生成 verify type4（64B 密文）。
 * 其它 ABI 回退 Kotlin 近似实现。
 */
internal object LelinkNativeVerify {
    /**
     * 未接入完整 hpplay 运行时前，禁止 dlopen 调 liblelink（178d4/314f5c 均会 SIGSEGV）。
     * 下一步：Kotlin 移植 FUN_00314f5c。
     */
    /**
     * dlopen 直调 liblelink 曲线签（Ghidra 名 `314f5c`，实机需在 arm32 验证；无全局态可能 SIGSEGV）。
     * 纯 Kotlin 曲线移植完成前，可与 [ENABLE_HPPLAY_FULL] 并行试机。
     */
    /** `sub_304F5C`（VA 0x304f5c）；pthread 大栈，不经 1769c。 */
    private const val ENABLE_HPPLAY_PLAIN = true
    /** `30769c+3078d4` 整链（VA 已对齐 IDA）；失败则回退 Kotlin CTR+裸 304f5c。 */
    private const val ENABLE_HPPLAY_FULL = true

    private var loaded = false

    fun isNativeActive(): Boolean = ENABLE_HPPLAY_PLAIN && loaded

    init {
        loaded = if (!ENABLE_HPPLAY_PLAIN) {
            Timber.i("LelinkNativeVerify: hpplay plain native disabled")
            false
        } else {
            runCatching {
                // 勿 System.loadLibrary("hpplay_liblelink")：会跑官方 JNI_OnLoad 易 abort。
                System.loadLibrary("lelink_verify_jni")
                true
            }.getOrElse {
                Timber.w(it, "lelink_verify_jni not available")
                false
            }
        }
    }

    /** liblelink 生成 64B 签名明文；CTR 密封在 Kotlin 侧完成。 */
    /** 优先：官方整链输出 64B verify 密文（FUN_003178d4）。 */
    fun verifyType4Enc64(
        context: Context,
        ourPriv: ByteArray,
        shared: ByteArray,
        peerProof: ByteArray,
        peerSalt: ByteArray,
        peerPub: ByteArray,
        ourSalt: ByteArray,
        ourPub: ByteArray,
    ): ByteArray? {
        if (!ENABLE_HPPLAY_FULL || !loaded || ourPriv.size != 32 || peerProof.size < 64) return null
        return runCatching {
            nativeVerifyType4Enc64(
                context, ourPriv, shared, peerProof, peerSalt, peerPub, ourSalt, ourPub
            )
        }.getOrElse {
            Timber.w(it, "native verify enc64 failed")
            null
        }
    }

    fun signaturePlain64(
        context: Context,
        ourPriv: ByteArray,
        shared: ByteArray,
        peerProof: ByteArray,
        peerSalt: ByteArray,
        peerPub: ByteArray,
        ourSalt: ByteArray,
        ourPub: ByteArray,
    ): ByteArray? {
        if (!loaded || ourPriv.size != 32 || peerProof.size < 64) return null
        return runCatching {
            nativeSealVerifyType4(
                context, ourPriv, shared, peerProof, peerSalt, peerPub, ourSalt, ourPub
            )
        }.getOrElse {
            Timber.w(it, "native signature plain failed")
            null
        }
    }

    /** 官方 305394：point=null 为 base keygen，否则 ECDH。 */
    fun curveScalarmult(context: Context, scalar: ByteArray, point: ByteArray?): ByteArray? {
        if (!loaded || scalar.size != 32) return null
        if (point != null && point.size != 32) return null
        return runCatching { nativeCurveScalarmult(context, scalar, point) }.getOrElse {
            Timber.w(it, "native curve scalarmult failed")
            null
        }
    }

    /** 2FF4B0：返回 edPub32‖edPriv64；edPriv[0:32] 可作 305394 标量。 */
    fun ed25519Keygen(context: Context, seed: ByteArray): ByteArray? {
        if (!loaded || seed.size != 32) return null
        return runCatching { nativeEd25519Keygen(context, seed) }.getOrElse {
            Timber.w(it, "native ed25519 keygen failed")
            null
        }
    }

    @JvmStatic
    private external fun nativeVerifyType4Enc64(
        context: Context,
        ourPriv: ByteArray,
        shared: ByteArray,
        peerProof: ByteArray,
        peerSalt: ByteArray,
        peerPub: ByteArray,
        ourSalt: ByteArray,
        ourPub: ByteArray,
    ): ByteArray?

    @JvmStatic
    private external fun nativeSealVerifyType4(
        context: Context,
        ourPriv: ByteArray,
        shared: ByteArray,
        peerProof: ByteArray,
        peerSalt: ByteArray,
        peerPub: ByteArray,
        ourSalt: ByteArray,
        ourPub: ByteArray,
    ): ByteArray?

    @JvmStatic
    private external fun nativeCurveScalarmult(
        context: Context,
        scalar: ByteArray,
        point: ByteArray?,
    ): ByteArray?

    @JvmStatic
    private external fun nativeEd25519Keygen(
        context: Context,
        seed: ByteArray,
    ): ByteArray?
}