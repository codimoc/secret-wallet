package uk.prismoid.secretwallet.data

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject
import uk.prismoid.secretwallet.model.AwsCredentials
import uk.prismoid.secretwallet.model.StorageType
import uk.prismoid.secretwallet.model.WalletConfig
import uk.prismoid.secretwallet.model.WalletConstants

/**
 * Hardware-backed EncryptedSharedPreferences storage for wallet configuration
 * (device salt key, AWS credentials, storage backend, session timeout, screen security).
 * Note: The memorable password is NEVER stored here.
 */
class ConfigStore(context: Context) {

    private val prefs: SharedPreferences = createEncryptedPrefs(context.applicationContext)

    private val _config = MutableStateFlow(readConfig())
    val config: StateFlow<WalletConfig> = _config.asStateFlow()

    private fun createEncryptedPrefs(appContext: Context): SharedPreferences {
        return try {
            val masterKey = MasterKey.Builder(appContext)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            EncryptedSharedPreferences.create(
                appContext,
                PREFS_NAME,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            )
        } catch (_: Exception) {
            // Fallback for rare keystore corruption on certain emulators
            appContext.getSharedPreferences(PREFS_NAME_FALLBACK, Context.MODE_PRIVATE)
        }
    }

    fun getConfig(): WalletConfig = _config.value

    fun saveConfig(newConfig: WalletConfig) {
        prefs.edit()
            .putString(KEY_SALT, newConfig.saltKey)
            .putString(KEY_STORAGE_TYPE, newConfig.storageType.wireValue)
            .putString(KEY_TABLE_NAME, newConfig.tableName)
            .putString(KEY_AWS_PROFILE, newConfig.awsProfile)
            .putString(KEY_AWS_ACCESS_KEY_ID, newConfig.awsCredentials.accessKeyId)
            .putString(KEY_AWS_SECRET_ACCESS_KEY, newConfig.awsCredentials.secretAccessKey)
            .putString(KEY_AWS_REGION, newConfig.awsCredentials.region)
            .putInt(KEY_SESSION_TIMEOUT, newConfig.sessionTimeoutSeconds)
            .putBoolean(KEY_PROTECT_SCREEN, newConfig.protectScreen)
            .putBoolean(KEY_LOCK_ON_BACKGROUND, newConfig.lockOnBackground)
            .apply()
        _config.value = newConfig
    }

    fun updateSaltKey(newSaltKey: String) {
        saveConfig(getConfig().copy(saltKey = newSaltKey))
    }

    /**
     * Parses a Python CLI `secretwallet.json` file so users migrating an existing desktop
     * wallet can import its device salt key, table name, storage type, and timeout.
     */
    fun importPythonConfigJson(jsonText: String): WalletConfig {
        val obj = JSONObject(jsonText)
        val current = getConfig()
        val key = obj.optString("key", current.saltKey)
        require(key.isNotBlank()) { "secretwallet.json does not contain a 'key' field" }
        val updated = current.copy(
            saltKey = key,
            tableName = obj.optString("table_name", current.tableName).ifBlank { WalletConstants.DEFAULT_TABLE_NAME },
            awsProfile = obj.optString("profile", current.awsProfile).ifBlank { WalletConstants.DEFAULT_AWS_PROFILE },
            storageType = if (obj.has("storage_type")) {
                StorageType.fromWireValue(obj.optString("storage_type"))
            } else {
                current.storageType
            },
            sessionTimeoutSeconds = obj.optInt("session_timeout", current.sessionTimeoutSeconds)
        )
        saveConfig(updated)
        return updated
    }

    /**
     * Exports a Python CLI compatible `secretwallet.json` (excluding AWS credentials,
     * which live separately in ~/.aws/credentials on desktop).
     */
    fun exportPythonConfigJson(): String {
        val cfg = getConfig()
        return JSONObject().apply {
            put("key", cfg.saltKey)
            put("profile", cfg.awsProfile)
            put("table_name", cfg.tableName)
            put("storage_type", cfg.storageType.wireValue)
            put("session_timeout", cfg.sessionTimeoutSeconds)
        }.toString(2)
    }

    private fun readConfig(): WalletConfig {
        return WalletConfig(
            saltKey = prefs.getString(KEY_SALT, "") ?: "",
            storageType = StorageType.fromWireValue(prefs.getString(KEY_STORAGE_TYPE, null)),
            tableName = prefs.getString(KEY_TABLE_NAME, WalletConstants.DEFAULT_TABLE_NAME)
                ?: WalletConstants.DEFAULT_TABLE_NAME,
            awsProfile = prefs.getString(KEY_AWS_PROFILE, WalletConstants.DEFAULT_AWS_PROFILE)
                ?: WalletConstants.DEFAULT_AWS_PROFILE,
            awsCredentials = AwsCredentials(
                accessKeyId = prefs.getString(KEY_AWS_ACCESS_KEY_ID, "") ?: "",
                secretAccessKey = prefs.getString(KEY_AWS_SECRET_ACCESS_KEY, "") ?: "",
                region = prefs.getString(KEY_AWS_REGION, "eu-west-1") ?: "eu-west-1"
            ),
            sessionTimeoutSeconds = prefs.getInt(KEY_SESSION_TIMEOUT, WalletConstants.DEFAULT_SESSION_TIMEOUT),
            protectScreen = prefs.getBoolean(KEY_PROTECT_SCREEN, true),
            lockOnBackground = prefs.getBoolean(KEY_LOCK_ON_BACKGROUND, true)
        )
    }

    companion object {
        private const val PREFS_NAME = "secret_wallet_encrypted_prefs"
        private const val PREFS_NAME_FALLBACK = "secret_wallet_prefs_fallback"
        private const val KEY_SALT = "salt_key"
        private const val KEY_STORAGE_TYPE = "storage_type"
        private const val KEY_TABLE_NAME = "table_name"
        private const val KEY_AWS_PROFILE = "aws_profile"
        private const val KEY_AWS_ACCESS_KEY_ID = "aws_access_key_id"
        private const val KEY_AWS_SECRET_ACCESS_KEY = "aws_secret_access_key"
        private const val KEY_AWS_REGION = "aws_region"
        private const val KEY_SESSION_TIMEOUT = "session_timeout"
        private const val KEY_PROTECT_SCREEN = "protect_screen"
        private const val KEY_LOCK_ON_BACKGROUND = "lock_on_background"
    }
}
