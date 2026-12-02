package top.jast.miracastreceiver.lelink

import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.HKDFParameters
import java.security.MessageDigest

internal object LelinkCrypto {
    fun sha512(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-512")
        parts.forEach { md.update(it) }
        return md.digest()
    }

    fun hkdfSha512(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val out = ByteArray(length)
        HKDFBytesGenerator(SHA512Digest()).apply {
            init(HKDFParameters(ikm, salt, info))
            generateBytes(out, 0, length)
        }
        return out
    }

    /** HAP ChaCha20-Poly1305: 12-byte nonce is ASCII padded with trailing zeros. */
    fun chachaSeal(key: ByteArray, nonceAscii: String, plaintext: ByteArray, aad: ByteArray? = null): ByteArray {
        val cipher = ChaCha20Poly1305()
        cipher.init(true, AEADParameters(KeyParameter(key), 128, nonce12(nonceAscii), aad))
        val out = ByteArray(cipher.getOutputSize(plaintext.size))
        val n = cipher.processBytes(plaintext, 0, plaintext.size, out, 0)
        cipher.doFinal(out, n)
        return out
    }

    fun chachaOpen(key: ByteArray, nonceAscii: String, ciphertextAndTag: ByteArray, aad: ByteArray? = null): ByteArray? = try {
        val cipher = ChaCha20Poly1305()
        cipher.init(false, AEADParameters(KeyParameter(key), 128, nonce12(nonceAscii), aad))
        val out = ByteArray(cipher.getOutputSize(ciphertextAndTag.size))
        val n = cipher.processBytes(ciphertextAndTag, 0, ciphertextAndTag.size, out, 0)
        val m = cipher.doFinal(out, n)
        out.copyOf(n + m)
    } catch (_: Exception) {
        null
    }

    private fun nonce12(ascii: String): ByteArray {
        val raw = ascii.toByteArray(Charsets.US_ASCII)
        return ByteArray(12).also { System.arraycopy(raw, 0, it, 0, minOf(raw.size, 12)) }
    }
}
