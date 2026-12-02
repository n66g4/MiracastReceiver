package top.jast.miracastreceiver.lelink

import org.junit.Assert.assertArrayEquals
import org.junit.Test
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random

class LelinkAesIdentityRoundtripTest {
    private fun javaxAes(key: ByteArray, data: ByteArray, encrypt: Boolean): ByteArray {
        val c = Cipher.getInstance("AES/ECB/NoPadding")
        c.init(if (encrypt) Cipher.ENCRYPT_MODE else Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"))
        return c.doFinal(data)
    }

    @Test
    fun sealOpenWithJavaxBlockOps() {
        val key = Random.Default.nextBytes(16)
        val iv0 = Random.Default.nextBytes(16)
        val plain = Random.Default.nextBytes(32)
        // mode1 seal: C = AES_dec(P xor IV); IV = C
        fun seal(p: ByteArray): ByteArray {
            val out = ByteArray(p.size)
            val iv = iv0.copyOf()
            var off = 0
            while (off < p.size) {
                val block = ByteArray(16)
                for (i in 0 until 16) block[i] = (p[off + i].toInt() xor iv[i].toInt()).toByte()
                val sealed = javaxAes(key, block, encrypt = false)
                System.arraycopy(sealed, 0, out, off, 16)
                System.arraycopy(sealed, 0, iv, 0, 16)
                off += 16
            }
            return out
        }
        fun open(c: ByteArray): ByteArray {
            val out = ByteArray(c.size)
            val iv = iv0.copyOf()
            var off = 0
            while (off < c.size) {
                val cipher = c.copyOfRange(off, off + 16)
                val dec = javaxAes(key, cipher, encrypt = true) // AES_enc
                for (i in 0 until 16) out[off + i] = (dec[i].toInt() xor iv[i].toInt()).toByte()
                System.arraycopy(cipher, 0, iv, 0, 16)
                off += 16
            }
            return out
        }
        assertArrayEquals(plain, open(seal(plain)))
    }

    @Test
    fun currentEngineRoundtrip() {
        val shared = Random.Default.nextBytes(32)
        val plain = Random.Default.nextBytes(32)
        val key = LelinkAesCtr.deriveAes128(shared, "LELINK-VERIFY_IDENTITY-KEY")
        val ctr = LelinkAesCtr.deriveAes128(shared, "LEINK-VERIFY-IDENTITY-NONCE")
        val enc = LelinkAesCtr.cryptEncrypt(key, ctr.copyOf(), plain)
        val dec = LelinkAesCtr.cryptDecrypt(key, ctr.copyOf(), enc)
        assertArrayEquals(plain, dec)
    }
}
