package top.jast.miracastreceiver.lelink

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.agreement.srp.SRP6Server
import org.bouncycastle.crypto.agreement.srp.SRP6VerifierGenerator
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.SRP6GroupParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import timber.log.Timber
import java.math.BigInteger
import java.security.SecureRandom

/**
 * Lelink HAP-style Pair-Setup / Pair-Verify (TLV8).
 * Free mode uses [SETUP_CODE] (wire digits, no dashes).
 */
internal class LelinkHapPairing(private val store: LelinkPairingStore) {
    @Volatile var verified = false
        private set

    /** ColorOS free cast skips HAP; treat connect as authorized. */
    fun allowFreeSession() {
        verified = true
        Timber.i("Lelink free-session authorized (no pair-verify)")
    }

    private var srpServer: SRP6Server? = null
    private var srpSessionKey: ByteArray? = null

    private var verifyTheirEcdh: ByteArray? = null
    private var verifyAccessoryEcdhPub: ByteArray? = null
    private var verifySessionKey: ByteArray? = null

    fun handlePairSetup(body: ByteArray): ByteArray {
        val tlv = LelinkTlv.parse(body)
        val state = tlv[LelinkTlv.STATE]?.firstOrNull()?.toInt()?.and(0xff) ?: 0
        return when (state) {
            1 -> pairSetupM1M2(tlv)
            3 -> pairSetupM3M4(tlv)
            5 -> pairSetupM5M6(tlv)
            else -> errorTlv()
        }
    }

    fun handlePairVerify(body: ByteArray): ByteArray {
        val tlv = LelinkTlv.parse(body)
        val state = tlv[LelinkTlv.STATE]?.firstOrNull()?.toInt()?.and(0xff) ?: 0
        return when (state) {
            1 -> pairVerifyM1M2(tlv)
            3 -> pairVerifyM3M4(tlv)
            else -> errorTlv()
        }
    }

    private fun pairSetupM1M2(tlv: Map<Int, ByteArray>): ByteArray {
        val method = tlv[LelinkTlv.METHOD]?.firstOrNull()?.toInt()?.and(0xff) ?: 1
        if (method == 0) {
            Timber.w("Lelink pair-setup: MFi not supported")
            return errorTlv()
        }
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val verifier = SRP6VerifierGenerator().apply { init(HAP_GROUP, SHA512Digest()) }
            .generateVerifier(salt, USERNAME, SETUP_CODE.toByteArray(Charsets.UTF_8))
        val server = SRP6Server().apply {
            init(HAP_GROUP, verifier, SHA512Digest(), SecureRandom())
        }
        srpServer = server
        val b = server.generateServerCredentials().toByteArrayUnsigned(SRP_N_BYTES)
        Timber.i("Lelink pair-setup M2")
        return LelinkTlv.encode(
            LelinkTlv.STATE to LelinkTlv.u8(2),
            LelinkTlv.SALT to salt,
            LelinkTlv.PUBLIC_KEY to b
        )
    }

    private fun pairSetupM3M4(tlv: Map<Int, ByteArray>): ByteArray {
        val server = srpServer ?: return errorTlv()
        val a = tlv[LelinkTlv.PUBLIC_KEY] ?: return errorTlv()
        val m1 = tlv[LelinkTlv.PROOF] ?: return errorTlv()
        return try {
            server.calculateSecret(BigInteger(1, a))
            if (!server.verifyClientEvidenceMessage(BigInteger(1, m1))) {
                Timber.w("Lelink pair-setup: client proof failed")
                return errorTlv()
            }
            val m2 = server.calculateServerEvidenceMessage().toByteArrayUnsigned(64)
            srpSessionKey = server.calculateSessionKey().toByteArrayUnsigned(64)
            Timber.i("Lelink pair-setup M4")
            LelinkTlv.encode(
                LelinkTlv.STATE to LelinkTlv.u8(4),
                LelinkTlv.PROOF to m2
            )
        } catch (e: Exception) {
            Timber.w(e, "Lelink pair-setup M3/M4 failed")
            errorTlv()
        }
    }

    private fun pairSetupM5M6(tlv: Map<Int, ByteArray>): ByteArray {
        val session = srpSessionKey ?: return errorTlv()
        val encKey = LelinkCrypto.hkdfSha512(
            session,
            "Pair-Setup-Encrypt-Salt".toByteArray(Charsets.UTF_8),
            "Pair-Setup-Encrypt-Info".toByteArray(Charsets.UTF_8),
            32
        )
        val encrypted = tlv[LelinkTlv.ENCRYPTED_DATA] ?: return errorTlv()
        val plain = LelinkCrypto.chachaOpen(encKey, "PS-Msg05", encrypted) ?: run {
            Timber.w("Lelink pair-setup M5: decrypt failed")
            return errorTlv()
        }
        val inner = LelinkTlv.parse(plain)
        val controllerId = inner[LelinkTlv.IDENTIFIER]?.toString(Charsets.UTF_8) ?: return errorTlv()
        val controllerLtpk = inner[LelinkTlv.PUBLIC_KEY] ?: return errorTlv()
        val controllerSig = inner[LelinkTlv.SIGNATURE] ?: return errorTlv()

        val deviceX = LelinkCrypto.hkdfSha512(
            session,
            "Pair-Setup-Controller-Sign-Salt".toByteArray(Charsets.UTF_8),
            "Pair-Setup-Controller-Sign-Info".toByteArray(Charsets.UTF_8),
            32
        )
        if (!edVerify(controllerLtpk, deviceX + controllerId.toByteArray(Charsets.UTF_8) + controllerLtpk, controllerSig)) {
            Timber.w("Lelink pair-setup M5: signature failed")
            return errorTlv()
        }
        store.saveController(controllerId, controllerLtpk)

        val accessoryX = LelinkCrypto.hkdfSha512(
            session,
            "Pair-Setup-Accessory-Sign-Salt".toByteArray(Charsets.UTF_8),
            "Pair-Setup-Accessory-Sign-Info".toByteArray(Charsets.UTF_8),
            32
        )
        val accessoryId = store.accessoryId
        val accessoryLtpk = store.accessoryPublic
        val accessorySig = edSign(
            store.accessoryPrivate,
            accessoryX + accessoryId.toByteArray(Charsets.UTF_8) + accessoryLtpk
        )
        val respEnc = LelinkCrypto.chachaSeal(
            encKey,
            "PS-Msg06",
            LelinkTlv.encode(
                LelinkTlv.IDENTIFIER to accessoryId.toByteArray(Charsets.UTF_8),
                LelinkTlv.PUBLIC_KEY to accessoryLtpk,
                LelinkTlv.SIGNATURE to accessorySig
            )
        )
        Timber.i("Lelink pair-setup complete")
        return LelinkTlv.encode(
            LelinkTlv.STATE to LelinkTlv.u8(6),
            LelinkTlv.ENCRYPTED_DATA to respEnc
        )
    }

    private fun pairVerifyM1M2(tlv: Map<Int, ByteArray>): ByteArray {
        val theirPub = tlv[LelinkTlv.PUBLIC_KEY] ?: return errorTlv()
        verifyTheirEcdh = theirPub
        val priv = X25519PrivateKeyParameters(SecureRandom())
        val ourPub = priv.generatePublicKey().encoded
        verifyAccessoryEcdhPub = ourPub
        val shared = ByteArray(32)
        X25519Agreement().apply { init(priv) }
            .calculateAgreement(X25519PublicKeyParameters(theirPub, 0), shared, 0)

        val sessionKey = LelinkCrypto.hkdfSha512(
            shared,
            "Pair-Verify-Encrypt-Salt".toByteArray(Charsets.UTF_8),
            "Pair-Verify-Encrypt-Info".toByteArray(Charsets.UTF_8),
            32
        )
        verifySessionKey = sessionKey

        val accessoryId = store.accessoryId.toByteArray(Charsets.UTF_8)
        val sig = edSign(store.accessoryPrivate, accessoryId + ourPub + theirPub)
        val enc = LelinkCrypto.chachaSeal(
            sessionKey,
            "PV-Msg02",
            LelinkTlv.encode(
                LelinkTlv.IDENTIFIER to accessoryId,
                LelinkTlv.SIGNATURE to sig
            )
        )
        Timber.i("Lelink pair-verify M2")
        return LelinkTlv.encode(
            LelinkTlv.STATE to LelinkTlv.u8(2),
            LelinkTlv.PUBLIC_KEY to ourPub,
            LelinkTlv.ENCRYPTED_DATA to enc
        )
    }

    private fun pairVerifyM3M4(tlv: Map<Int, ByteArray>): ByteArray {
        val sessionKey = verifySessionKey ?: return errorTlv()
        val theirPub = verifyTheirEcdh ?: return errorTlv()
        val ourPub = verifyAccessoryEcdhPub ?: return errorTlv()
        val encrypted = tlv[LelinkTlv.ENCRYPTED_DATA] ?: return errorTlv()
        val plain = LelinkCrypto.chachaOpen(sessionKey, "PV-Msg03", encrypted) ?: run {
            Timber.w("Lelink pair-verify M3: decrypt failed")
            return errorTlv()
        }
        val inner = LelinkTlv.parse(plain)
        val identifier = inner[LelinkTlv.IDENTIFIER]?.toString(Charsets.UTF_8) ?: return errorTlv()
        val signature = inner[LelinkTlv.SIGNATURE] ?: return errorTlv()
        val ltpk = store.controllerLtpk(identifier) ?: run {
            Timber.w("Lelink pair-verify: unknown controller $identifier")
            return errorTlv()
        }
        val withId = identifier.toByteArray(Charsets.UTF_8) + theirPub + ourPub
        if (!edVerify(ltpk, withId, signature) && !edVerify(ltpk, theirPub + ourPub, signature)) {
            Timber.w("Lelink pair-verify: signature failed")
            return errorTlv()
        }
        verified = true
        Timber.i("Lelink pair-verify completed")
        return LelinkTlv.encode(LelinkTlv.STATE to LelinkTlv.u8(4))
    }

    fun resetSessionFlags() {
        verified = false
        srpServer = null
        srpSessionKey = null
        verifyTheirEcdh = null
        verifyAccessoryEcdhPub = null
        verifySessionKey = null
    }

    private fun errorTlv() = LelinkTlv.encode(
        LelinkTlv.STATE to LelinkTlv.u8(2),
        LelinkTlv.ERROR to LelinkTlv.u8(2)
    )

    private fun edSign(priv: Ed25519PrivateKeyParameters, msg: ByteArray): ByteArray =
        Ed25519Signer().run {
            init(true, priv)
            update(msg, 0, msg.size)
            generateSignature()
        }

    private fun edVerify(pub: ByteArray, msg: ByteArray, sig: ByteArray): Boolean = try {
        Ed25519Signer().run {
            init(false, Ed25519PublicKeyParameters(pub, 0))
            update(msg, 0, msg.size)
            verifySignature(sig)
        }
    } catch (_: Exception) {
        false
    }

    private fun BigInteger.toByteArrayUnsigned(size: Int): ByteArray {
        val raw = toByteArray()
        val start = if (raw.isNotEmpty() && raw[0] == 0.toByte()) 1 else 0
        val len = raw.size - start
        return when {
            len == size -> raw.copyOfRange(start, raw.size)
            len > size -> raw.copyOfRange(raw.size - size, raw.size)
            else -> ByteArray(size).also { System.arraycopy(raw, start, it, size - len, len) }
        }
    }

    companion object {
        const val SETUP_CODE = "00000000"
        private val USERNAME = "Pair-Setup".toByteArray(Charsets.UTF_8)
        private const val SRP_N_BYTES = 384
        private val HAP_N = BigInteger(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B2251" +
                "4A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C" +
                "42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007C" +
                "B8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED52907" +
                "7096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC" +
                "07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAA" +
                "C42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4" +
                "C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64" +
                "521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B" +
                "82D120A93AD2CAFFFFFFFFFFFFFFFF",
            16
        )
        private val HAP_GROUP = SRP6GroupParameters(HAP_N, BigInteger.valueOf(5))
    }
}
