package top.jast.miracastreceiver.lelink

/** HAP/Lelink TLV8: type(u8) + length(u8) + value[length], multi-chunk for length>255. */
internal object LelinkTlv {
    const val METHOD = 0x00
    const val IDENTIFIER = 0x01
    const val SALT = 0x02
    const val PUBLIC_KEY = 0x03
    const val PROOF = 0x04
    const val ENCRYPTED_DATA = 0x05
    const val STATE = 0x06
    const val ERROR = 0x07
    const val SIGNATURE = 0x0A
    const val FLAGS = 0x13

    fun parse(body: ByteArray): Map<Int, ByteArray> {
        val out = mutableMapOf<Int, ByteArray>()
        var i = 0
        while (i + 2 <= body.size) {
            val type = body[i].toInt() and 0xff
            val len = body[i + 1].toInt() and 0xff
            i += 2
            require(i + len <= body.size) { "TLV truncated type=$type len=$len" }
            val chunk = body.copyOfRange(i, i + len)
            i += len
            out[type] = out[type]?.let { it + chunk } ?: chunk
        }
        return out
    }

    fun encode(vararg entries: Pair<Int, ByteArray>): ByteArray {
        val size = entries.sumOf { (_, v) ->
            var rem = v.size
            var n = 0
            do {
                n += 2 + minOf(rem, 255)
                rem -= minOf(rem, 255)
            } while (rem > 0)
            n
        }
        val out = ByteArray(size)
        var o = 0
        for ((type, value) in entries) {
            var offset = 0
            do {
                val n = minOf(value.size - offset, 255)
                out[o++] = type.toByte()
                out[o++] = n.toByte()
                System.arraycopy(value, offset, out, o, n)
                o += n
                offset += n
            } while (offset < value.size)
        }
        return out
    }

    fun u8(v: Int) = byteArrayOf(v.toByte())
}
