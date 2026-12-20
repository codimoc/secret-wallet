package uk.prismoid.secretwallet.data

import org.json.JSONArray
import org.json.JSONObject
import uk.prismoid.secretwallet.model.Secret

/**
 * Serializes/deserializes secrets in the exact JSON backup format used by
 * Python `secret_wallet save` and `secret_wallet load`, plus plaintext `dump`.
 */
object BackupSerializer {

    fun toJson(secrets: List<Secret>): String {
        val array = JSONArray()
        for (secret in secrets) {
            val infoObj = JSONObject()
            for ((k, v) in secret.info) {
                infoObj.put(k, v)
            }
            val item = JSONObject().apply {
                put("domain", secret.domain)
                put("access", secret.access)
                put("timestamp", secret.timestamp)
                put("uid", secret.userId)
                put("pwd", secret.password)
                put("info", infoObj)
            }
            array.put(item)
        }
        return array.toString(2)
    }

    fun fromJson(jsonText: String): List<Secret> {
        val array = JSONArray(jsonText)
        val result = mutableListOf<Secret>()
        for (i in 0 until array.length()) {
            val obj = array.getJSONObject(i)
            val infoMap = LinkedHashMap<String, String>()
            val infoObj = obj.optJSONObject("info")
            if (infoObj != null) {
                val keys = infoObj.keys()
                while (keys.hasNext()) {
                    val key = keys.next()
                    infoMap[key] = infoObj.optString(key, "")
                }
            }
            result += Secret(
                domain = obj.getString("domain"),
                access = obj.getString("access"),
                userId = obj.optString("uid", ""),
                password = obj.optString("pwd", ""),
                info = infoMap,
                timestamp = obj.optString("timestamp", "")
            )
        }
        return result
    }

    /**
     * Plaintext dump matching Python `secretwallet/utils/ioutils.py` display_secret().
     */
    fun toPlainTextDump(secrets: List<Secret>): String {
        val sb = StringBuilder()
        for (secret in secrets) {
            sb.appendLine("**********************************************************")
            sb.appendLine("Secret id:")
            sb.appendLine(String.format("%-20s: %s", "domain", secret.domain))
            sb.appendLine(String.format("%-20s: %s", "access", secret.access))
            sb.appendLine()
            sb.appendLine("Secret credentials:")
            sb.appendLine(String.format("%-20s: %s", "login", secret.userId))
            sb.appendLine(String.format("%-20s: %s", "password", secret.password))
            if (secret.info.isNotEmpty()) {
                sb.appendLine()
                sb.appendLine("Secret extra info:")
                for (key in secret.info.keys.sorted()) {
                    sb.appendLine(String.format("%-20s: %s", key, secret.info[key] ?: ""))
                }
            }
            sb.appendLine()
            sb.appendLine(String.format("%-20s: %s", "Last updated", secret.timestamp))
            sb.appendLine("**********************************************************")
        }
        return sb.toString()
    }
}
