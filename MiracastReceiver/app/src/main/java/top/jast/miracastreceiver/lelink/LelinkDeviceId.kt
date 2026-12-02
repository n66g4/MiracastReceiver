package top.jast.miracastreceiver.lelink

import java.security.MessageDigest

/** 乐播 mDNS TXT `u`：MD5(大写无冒号 MAC)，与 `MacUtil.getMacMd5` 一致。 */
internal object LelinkDeviceId {
    fun macMd5Upper(mac: String): String {
        val raw = mac.replace(":", "").uppercase()
        if (raw.isEmpty() || raw == "000000000000" || raw == "020000000000") return ""
        val digest = MessageDigest.getInstance("MD5").digest(raw.toByteArray(Charsets.US_ASCII))
        return digest.joinToString("") { "%02X".format(it) }
    }
}