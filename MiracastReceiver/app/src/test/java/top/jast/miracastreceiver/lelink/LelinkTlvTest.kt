package top.jast.miracastreceiver.lelink

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class LelinkTlvTest {
    @Test
    fun roundTrip() {
        val encoded = LelinkTlv.encode(
            LelinkTlv.STATE to LelinkTlv.u8(2),
            LelinkTlv.PUBLIC_KEY to ByteArray(32) { it.toByte() }
        )
        val parsed = LelinkTlv.parse(encoded)
        assertEquals(2, parsed[LelinkTlv.STATE]!![0].toInt() and 0xff)
        assertArrayEquals(ByteArray(32) { it.toByte() }, parsed[LelinkTlv.PUBLIC_KEY])
    }

    @Test
    fun multiChunkLongValue() {
        val value = ByteArray(300) { 7 }
        val encoded = LelinkTlv.encode(LelinkTlv.ENCRYPTED_DATA to value)
        val parsed = LelinkTlv.parse(encoded)
        assertArrayEquals(value, parsed[LelinkTlv.ENCRYPTED_DATA])
    }

    @Test
    fun binaryTlv32RoundTripAndColorOsSample() {
        val sample = (
            "030000004000000097c94581bf04ac17fa8905f4982640df49696ccb0d2110026bb9bba92f5b015a" +
                "319ac8a3b5bdf90bbcb66a21ebc735974067181a2aa5c910365b412741f5eaeb" +
                "020000000100000001010000000100000001000000000400000000010001"
            ).chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val parsed = LelinkBinaryTlv.parse(sample)
        assertEquals(64, parsed[3]!!.size)
        assertEquals(1, parsed[2]!![0].toInt() and 0xff)
        assertEquals(1, parsed[1]!![0].toInt() and 0xff)
        assertArrayEquals(byteArrayOf(0, 1, 0, 1), parsed[0])
        val encoded = LelinkBinaryTlv.encode(
            LelinkBinaryTlv.TYPE_DATA_PORT_OR_VERIFY to LelinkBinaryTlv.u32(36433)
        )
        assertEquals(36433, LelinkBinaryTlv.parse(encoded)[LelinkBinaryTlv.TYPE_DATA_PORT_OR_VERIFY]!!.let {
            (it[0].toInt() and 255) or ((it[1].toInt() and 255) shl 8) or
                ((it[2].toInt() and 255) shl 16) or ((it[3].toInt() and 255) shl 24)
        })
    }
}
