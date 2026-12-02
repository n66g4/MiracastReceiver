package top.jast.miracastreceiver.lelink

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * HappyCast5 /lelink-setup body: type(u32 LE) + length(u32 LE) + value.
 * Observed request: type3=64B crypto, type2=encrypt-mode, type1=flag, type0=version.
 */
internal object LelinkBinaryTlv {
    const val TYPE_VERSION = 0
    const val TYPE_FLAG = 1
    /** Message stage: setup req=1 / setup resp=2 / verify req=3 / verify resp=4. */
    const val TYPE_STAGE = 2
    const val TYPE_CRYPTO = 3
    /** Setup resp: data-port. Verify req/resp: 64B proof (same id, different message). */
    const val TYPE_DATA_PORT_OR_VERIFY = 4
    const val TYPE_UDP_PORT = 5
    const val TYPE_EVENT_PORT = 6
    const val TYPE_MOUSE_PORT = 7
    const val TYPE_MAX_SEQ = 8
    const val TYPE_STREAM = 9

    const val STAGE_SETUP_REQ = 1
    const val STAGE_SETUP_RESP = 2
    const val STAGE_VERIFY_REQ = 3
    const val STAGE_VERIFY_RESP = 4
    /** 同一 verify 连接第二阶段：req 带 type5=64B 发端签名，resp 带 type5=32B 收端 salt。 */
    const val STAGE_VERIFY_M3_REQ = 5
    const val STAGE_VERIFY_M3_RESP = 6

    fun looksLike(body: ByteArray): Boolean {
        if (body.size < 8) return false
        if (body.size >= 8 && String(body, 0, minOf(8, body.size), Charsets.US_ASCII) == "bplist00") return false
        if (body.firstOrNull()?.toInt()?.toChar() == '{' || body.firstOrNull()?.toInt()?.toChar() == '<') return false
        return runCatching { parse(body).isNotEmpty() }.getOrDefault(false)
    }

    fun parse(body: ByteArray): Map<Int, ByteArray> {
        val out = linkedMapOf<Int, ByteArray>()
        var off = 0
        while (off + 8 <= body.size) {
            val bb = ByteBuffer.wrap(body, off, 8).order(ByteOrder.LITTLE_ENDIAN)
            val type = bb.int
            val len = bb.int
            off += 8
            require(len >= 0 && off + len <= body.size) { "TLV32 truncated type=$type len=$len" }
            out[type] = body.copyOfRange(off, off + len)
            off += len
        }
        return out
    }

    fun encode(vararg entries: Pair<Int, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        for ((type, value) in entries) {
            val head = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
            head.putInt(type)
            head.putInt(value.size)
            out.write(head.array())
            out.write(value)
        }
        return out.toByteArray()
    }

    fun u32(value: Int): ByteArray =
        ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value).array()

    fun u8(value: Int): ByteArray = byteArrayOf((value and 0xff).toByte())
}
