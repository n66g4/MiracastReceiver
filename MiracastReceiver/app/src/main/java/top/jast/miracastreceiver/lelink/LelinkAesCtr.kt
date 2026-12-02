package top.jast.miracastreceiver.lelink

import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * liblelink handshake AES-128-CTR 变体（FUN_00309108）。
 * Key/nonce: SHA512(label || shared_secret)[0:16]。
 *
 * mode1 seal: C = AES_decrypt(P⊕IV); IV=C
 * mode0 open: P = AES_encrypt(C)⊕IV; IV=C
 * identity 路径用标准 AES/ECB（自研 TD 逆表曾与 AES_decrypt 不一致，导致 idOk 恒 false）。
 */
internal object LelinkAesCtr {
    fun deriveAes128(shared: ByteArray, label: String): ByteArray =
        LelinkCrypto.sha512(label.toByteArray(Charsets.US_ASCII), shared).copyOf(16)

    fun cryptDecrypt(key: ByteArray, counter: ByteArray, data: ByteArray): ByteArray =
        openWithAesEcb(key, counter.copyOf(16), data)

    fun cryptEncrypt(key: ByteArray, counter: ByteArray, data: ByteArray): ByteArray =
        sealWithAesEcb(key, counter.copyOf(16), data)

    /** 标准 AES-128-CTR（对照用）。 */
    fun standardCtr(key: ByteArray, iv16: ByteArray, data: ByteArray): ByteArray {
        val c = javax.crypto.Cipher.getInstance("AES/CTR/NoPadding")
        c.init(
            javax.crypto.Cipher.ENCRYPT_MODE,
            javax.crypto.spec.SecretKeySpec(key, "AES"),
            javax.crypto.spec.IvParameterSpec(iv16.copyOf(16))
        )
        return c.doFinal(data)
    }

    /** Verify type4 回退：128B layout 日程仍走自定义引擎。 */
    fun cryptEncryptVerify(session128: ByteArray, counter: ByteArray, plain: ByteArray): ByteArray {
        val nonce = counter.copyOf(16)
        return LelinkAesEngine.fromSessionLayout128(session128).hpplaySeal(plain, nonce)
    }

    private fun aesEcb(key: ByteArray, block16: ByteArray, encrypt: Boolean): ByteArray {
        val c = Cipher.getInstance("AES/ECB/NoPadding")
        c.init(
            if (encrypt) Cipher.ENCRYPT_MODE else Cipher.DECRYPT_MODE,
            SecretKeySpec(key, "AES")
        )
        return c.doFinal(block16)
    }

    private fun sealWithAesEcb(key: ByteArray, iv0: ByteArray, plain: ByteArray): ByteArray {
        val out = ByteArray(plain.size)
        val iv = iv0.copyOf(16)
        var off = 0
        while (off < plain.size) {
            val n = minOf(16, plain.size - off)
            val block = ByteArray(16)
            for (i in 0 until n) block[i] = (plain[off + i].toInt() xor iv[i].toInt()).toByte()
            val sealed = aesEcb(key, block, encrypt = false)
            System.arraycopy(sealed, 0, out, off, n)
            System.arraycopy(sealed, 0, iv, 0, 16)
            off += 16
        }
        return out
    }

    private fun openWithAesEcb(key: ByteArray, iv0: ByteArray, cipher: ByteArray): ByteArray {
        val out = ByteArray(cipher.size)
        val iv = iv0.copyOf(16)
        var off = 0
        while (off < cipher.size) {
            val n = minOf(16, cipher.size - off)
            val block = ByteArray(16)
            System.arraycopy(cipher, off, block, 0, n)
            val saved = block.copyOf()
            val dec = aesEcb(key, block, encrypt = true)
            for (i in 0 until n) out[off + i] = (dec[i].toInt() xor iv[i].toInt()).toByte()
            System.arraycopy(saved, 0, iv, 0, 16)
            off += 16
        }
        return out
    }
}