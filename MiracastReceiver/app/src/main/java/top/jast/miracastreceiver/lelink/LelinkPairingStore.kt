package top.jast.miracastreceiver.lelink

import android.content.Context
import android.util.Base64
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import java.security.SecureRandom

/** Persists accessory Ed25519 identity and paired controller LTPKs. */
internal class LelinkPairingStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("lelink_pairing", Context.MODE_PRIVATE)

    val accessoryPrivate: Ed25519PrivateKeyParameters by lazy {
        val saved = prefs.getString(KEY_SEED, null)
        val seed = if (saved != null) {
            Base64.decode(saved, Base64.NO_WRAP)
        } else {
            ByteArray(32).also { SecureRandom().nextBytes(it) }.also {
                prefs.edit().putString(KEY_SEED, Base64.encodeToString(it, Base64.NO_WRAP)).apply()
            }
        }
        Ed25519PrivateKeyParameters(seed, 0)
    }

    val accessoryPublic: ByteArray get() = accessoryPrivate.generatePublicKey().encoded

    val accessoryId: String by lazy {
        prefs.getString(KEY_ID, null) ?: run {
            val id = ByteArray(36).also { SecureRandom().nextBytes(it) }
                .joinToString("") { "%02x".format(it) }.take(36)
            prefs.edit().putString(KEY_ID, id).apply()
            id
        }
    }

    fun saveController(identifier: String, ltpk: ByteArray) {
        prefs.edit()
            .putString(KEY_CTRL_PREFIX + identifier, Base64.encodeToString(ltpk, Base64.NO_WRAP))
            .apply()
    }

    fun controllerLtpk(identifier: String): ByteArray? {
        val b64 = prefs.getString(KEY_CTRL_PREFIX + identifier, null) ?: return null
        return Base64.decode(b64, Base64.NO_WRAP)
    }

    companion object {
        private const val KEY_SEED = "ed25519_seed"
        private const val KEY_ID = "accessory_id"
        private const val KEY_CTRL_PREFIX = "ctrl_"
    }
}
