package top.jast.miracastreceiver.lelink

/**
 * liblelink AES-128 (FUN_003081e4 key expand + FUN_00308a14 block + FUN_00309108 CTR).
 */
internal class LelinkAesEngine private constructor(
    private val rounds: Int,
    private val rk: IntArray
) {
    constructor(derivedKey16: ByteArray) : this(10, expandKey16(derivedKey16))

  /** peerSalt‖peerPub‖ourSalt‖ourPub — schedule for verify SIGNATURE CTR (FUN_003178d4). */
    companion object {
        fun fromSessionLayout128(layout128: ByteArray): LelinkAesEngine {
            require(layout128.size == 128)
            return LelinkAesEngine(10, expandHpplay128(layout128))
        }

        private fun expandKey16(key: ByteArray): IntArray {
            require(key.size == 16)
            val w = IntArray(44)
            for (i in 0 until 4) w[i] = readLe32Static(key, i * 4)
            var base = 0
            repeat(10) { round ->
                val sub = LelinkHandshakeMix.subWord(w[base + 3])
                val idx = base + 4
                w[idx] = w[base] xor LelinkHandshakeMix.RCON[round] xor sub
                w[idx + 1] = w[base + 1] xor w[idx]
                w[idx + 2] = w[base + 2] xor w[idx + 1]
                w[idx + 3] = w[base + 3] xor w[idx + 2]
                base += 4
            }
            return w
        }

        /** FUN_003081e4 (len 0x80). */
        private fun expandHpplay128(input: ByteArray): IntArray {
            val words = IntArray(44)
            for (i in 0 until 32) words[i] = readLe32Static(input, i * 4)
            var base = 0
            repeat(10) { round ->
                val sub = LelinkHandshakeMix.subWord(words[base + 3])
                val idx = base + 4
                words[idx] = words[base] xor LelinkHandshakeMix.RCON[round] xor sub
                words[idx + 1] = words[base + 1] xor words[idx]
                words[idx + 2] = words[base + 2] xor words[idx + 1]
                words[idx + 3] = words[base + 3] xor words[idx + 2]
                base += 4
            }
            return words
        }

        private fun readLe32Static(b: ByteArray, off: Int): Int =
            (b[off].toInt() and 0xff) or
                ((b[off + 1].toInt() and 0xff) shl 8) or
                ((b[off + 2].toInt() and 0xff) shl 16) or
                ((b[off + 3].toInt() and 0xff) shl 24)
    }

    fun ctr(data: ByteArray, nonce16: ByteArray): ByteArray {
        val counter = nonce16.copyOf(16)
        val out = ByteArray(data.size)
        var off = 0
        while (off < data.size) {
            val block = ByteArray(16)
            encryptBlock(counter, block)
            incrementCounter(counter)
            val n = minOf(16, data.size - off)
            for (i in 0 until n) out[off + i] = (data[off + i].toInt() xor block[i].toInt()).toByte()
            off += n
        }
        return out
    }

    /** FUN_00309108 param_2==0 (phone encrypts identity / we decrypt verify proof). */
    fun hpplayOpen(ciphertext: ByteArray, nonce16: ByteArray): ByteArray {
        val counter = nonce16.copyOf(16)
        val out = ByteArray(ciphertext.size)
        var off = 0
        while (off < ciphertext.size) {
            val n = minOf(16, ciphertext.size - off)
            val block = ByteArray(16)
            System.arraycopy(ciphertext, off, block, 0, n)
            val saved = block.copyOf()
            val keystream = ByteArray(16)
            encryptBlock(block, keystream)
            for (i in 0 until n) out[off + i] = (keystream[i].toInt() xor counter[i].toInt()).toByte()
            System.arraycopy(saved, 0, counter, 0, 16)
            off += 16
        }
        return out
    }

    /** FUN_00309108 param_2==1 (sink verify response, FUN_003084c0 on xor block). */
    fun hpplaySeal(plain: ByteArray, nonce16: ByteArray): ByteArray {
        val counter = nonce16.copyOf(16)
        val out = ByteArray(plain.size)
        var off = 0
        while (off < plain.size) {
            val n = minOf(16, plain.size - off)
            val block = ByteArray(16)
            for (i in 0 until n) block[i] = (plain[off + i].toInt() xor counter[i].toInt()).toByte()
            val sealed = ByteArray(16)
            hpplayInverseBlock(block, sealed)
            System.arraycopy(sealed, 0, out, off, n)
            System.arraycopy(sealed, 0, counter, 0, 16)
            off += 16
        }
        return out
    }

    /** FUN_003084c0 inverse T-table block (mode-1 CTR). */
    private fun hpplayInverseBlock(block16: ByteArray, out16: ByteArray) {
        var s0 = readLe32(block16, 0) xor rk[0]
        var s1 = readLe32(block16, 4) xor rk[1]
        var s2 = readLe32(block16, 8) xor rk[2]
        var s3 = readLe32(block16, 12) xor rk[3]
        var k = 4
        val T0 = LelinkAesTdTables.TD0
        val T1 = LelinkAesTdTables.TD1
        val T2 = LelinkAesTdTables.TD2
        val T3 = LelinkAesTdTables.TD3
        repeat(rounds - 1) {
            val t0 = T0[s0 and 0xff] xor T1[(s3 shr 8) and 0xff] xor T2[(s2 shr 16) and 0xff] xor T3[s1 ushr 24] xor rk[k]
            val t1 = T0[s1 and 0xff] xor T1[(s0 shr 8) and 0xff] xor T2[(s3 shr 16) and 0xff] xor T3[s2 ushr 24] xor rk[k + 1]
            val t2 = T0[s2 and 0xff] xor T1[(s1 shr 8) and 0xff] xor T2[(s0 shr 16) and 0xff] xor T3[s3 ushr 24] xor rk[k + 2]
            val t3 = T0[s3 and 0xff] xor T1[(s2 shr 8) and 0xff] xor T2[(s1 shr 16) and 0xff] xor T3[s0 ushr 24] xor rk[k + 3]
            s0 = t0; s1 = t1; s2 = t2; s3 = t3
            k += 4
        }
        val S = LelinkAesTdTables.SB
        fun fin(v0: Int, v1: Int, v2: Int, v3: Int, rk0: Int): Int =
            (S[v0 and 0xff] and 0xff) or
                ((S[(v3 shr 8) and 0xff] and 0xff) shl 8) or
                ((S[(v2 shr 16) and 0xff] and 0xff) shl 16) or
                ((S[(v1 ushr 24) and 0xff] and 0xff) shl 24) xor rk0
        writeLe32(out16, 0, fin(s0, s1, s2, s3, rk[k]))
        writeLe32(out16, 4, fin(s1, s2, s3, s0, rk[k + 1]))
        writeLe32(out16, 8, fin(s2, s3, s0, s1, rk[k + 2]))
        writeLe32(out16, 12, fin(s3, s0, s1, s2, rk[k + 3]))
    }

    private fun encryptBlock(input16: ByteArray, out16: ByteArray) {
        var s0 = readLe32(input16, 0) xor rk[0]
        var s1 = readLe32(input16, 4) xor rk[1]
        var s2 = readLe32(input16, 8) xor rk[2]
        var s3 = readLe32(input16, 12) xor rk[3]
        var k = 4
        val T0 = LelinkAesTables.TE0
        val T1 = LelinkAesTables.TE1
        val T2 = LelinkAesTables.TE2
        val T3 = LelinkAesTables.TE3
        repeat(rounds - 1) {
            val t0 = T0[s0 and 0xff] xor T1[(s1 shr 8) and 0xff] xor T2[(s2 shr 16) and 0xff] xor T3[s3 ushr 24] xor rk[k]
            val t1 = T0[s1 and 0xff] xor T1[(s2 shr 8) and 0xff] xor T2[(s3 shr 16) and 0xff] xor T3[s0 ushr 24] xor rk[k + 1]
            val t2 = T0[s2 and 0xff] xor T1[(s3 shr 8) and 0xff] xor T2[(s0 shr 16) and 0xff] xor T3[s1 ushr 24] xor rk[k + 2]
            val t3 = T0[s3 and 0xff] xor T1[(s0 shr 8) and 0xff] xor T2[(s1 shr 16) and 0xff] xor T3[s2 ushr 24] xor rk[k + 3]
            s0 = t0; s1 = t1; s2 = t2; s3 = t3
            k += 4
        }
        val S = LelinkAesTables.SB
        fun fin(v0: Int, v1: Int, v2: Int, v3: Int, rk0: Int): Int =
            (S[v0 and 0xff].toInt() and 0xff) or
                ((S[(v1 shr 8) and 0xff].toInt() and 0xff) shl 8) or
                ((S[(v2 shr 16) and 0xff].toInt() and 0xff) shl 16) or
                ((S[v3 ushr 24].toInt() and 0xff) shl 24) xor rk0
        writeLe32(out16, 0, fin(s0, s1, s2, s3, rk[k]))
        writeLe32(out16, 4, fin(s1, s2, s3, s0, rk[k + 1]))
        writeLe32(out16, 8, fin(s2, s3, s0, s1, rk[k + 2]))
        writeLe32(out16, 12, fin(s3, s0, s1, s2, rk[k + 3]))
    }

    private fun incrementCounter(counter: ByteArray) {
        for (i in counter.size - 1 downTo 0) {
            val v = (counter[i].toInt() and 0xff) + 1
            counter[i] = v.toByte()
            if (v and 0xff != 0) return
        }
    }

    private fun readLe32(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xff) or
            ((b[off + 1].toInt() and 0xff) shl 8) or
            ((b[off + 2].toInt() and 0xff) shl 16) or
            ((b[off + 3].toInt() and 0xff) shl 24)

    private fun writeLe32(b: ByteArray, off: Int, v: Int) {
        b[off] = v.toByte()
        b[off + 1] = (v ushr 8).toByte()
        b[off + 2] = (v ushr 16).toByte()
        b[off + 3] = (v ushr 24).toByte()
    }
}