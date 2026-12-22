package uk.prismoid.secretwallet.storage

import org.json.JSONArray
import org.json.JSONObject
import uk.prismoid.secretwallet.crypto.CryptUtils
import uk.prismoid.secretwallet.model.AwsCredentials
import uk.prismoid.secretwallet.model.Secret
import uk.prismoid.secretwallet.model.SecretKey
import uk.prismoid.secretwallet.model.TableBackup
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets

class AwsDynamoException(
    val statusCode: Int,
    val errorType: String,
    override val message: String
) : IOException("DynamoDB error ($statusCode $errorType): $message")

/**
 * AWS DynamoDB storage backend matching secretwallet/storage/aws_dynamo.py.
 * Uses direct DynamoDB JSON 1.0 API calls signed with AWS SigV4.
 */
class AwsDynamoTable(
    private val tableName: String,
    private val credentials: AwsCredentials,
    private val endpointOverride: String? = null,
    private val pollIntervalMs: Long = 1_500L
) : SecretTable {

    companion object {
        private const val MAX_REPEAT = 3
        private const val CONNECT_TIMEOUT_MS = 15_000
        private const val READ_TIMEOUT_MS = 20_000
        private const val TARGET_PREFIX = "DynamoDB_20120810."
        private const val CONTENT_TYPE = "application/x-amz-json-1.0"
    }

    private val endpointUrl: URL
        get() = URL(endpointOverride ?: "https://dynamodb.${credentials.region}.amazonaws.com/")

    override fun hasTable(tableName: String?): Boolean {
        val target = tableName ?: this.tableName
        var lastEvaluatedTableName: String? = null
        do {
            val body = JSONObject()
            if (lastEvaluatedTableName != null) {
                body.put("ExclusiveStartTableName", lastEvaluatedTableName)
            }
            val resp = invokeAction("ListTables", body)
            val names = resp.optJSONArray("TableNames")
            if (names != null) {
                for (i in 0 until names.length()) {
                    if (names.getString(i) == target) return true
                }
            }
            lastEvaluatedTableName = resp.optString("LastEvaluatedTableName", "").ifEmpty { null }
        } while (lastEvaluatedTableName != null)
        return false
    }

    override fun createTable(tableName: String?) {
        val target = tableName ?: this.tableName
        if (hasTable(target)) return

        val body = JSONObject().apply {
            put("TableName", target)
            put(
                "KeySchema",
                JSONArray().apply {
                    put(JSONObject().put("AttributeName", "domain").put("KeyType", "HASH"))
                    put(JSONObject().put("AttributeName", "access").put("KeyType", "RANGE"))
                }
            )
            put(
                "AttributeDefinitions",
                JSONArray().apply {
                    put(JSONObject().put("AttributeName", "domain").put("AttributeType", "S"))
                    put(JSONObject().put("AttributeName", "access").put("AttributeType", "S"))
                }
            )
            put(
                "ProvisionedThroughput",
                JSONObject().put("ReadCapacityUnits", 5).put("WriteCapacityUnits", 5)
            )
        }
        invokeAction("CreateTable", body)
        waitUntilTableActive(target)
    }

    private fun waitUntilTableActive(target: String, timeoutMs: Long = 60_000L) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            try {
                val resp = invokeAction("DescribeTable", JSONObject().put("TableName", target))
                val status = resp.optJSONObject("Table")?.optString("TableStatus")
                if (status == "ACTIVE") return
            } catch (_: AwsDynamoException) {
                // Table may still be initializing
            }
            Thread.sleep(pollIntervalMs)
        }
        throw AwsDynamoException(0, "Timeout", "Timed out waiting for table '$target' to become ACTIVE")
    }

    private fun waitUntilTableNotExists(target: String, timeoutMs: Long = 120_000L) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            try {
                invokeAction("DescribeTable", JSONObject().put("TableName", target))
            } catch (e: AwsDynamoException) {
                if (e.errorType == "ResourceNotFoundException") return
                throw e
            }
            Thread.sleep(pollIntervalMs)
        }
        throw AwsDynamoException(0, "Timeout", "Timed out waiting for table '$target' to be deleted")
    }

    override fun dropTable() {
        invokeAction("DeleteTable", JSONObject().put("TableName", tableName))
    }

    override fun backupTable(backupName: String): String? {
        val body = JSONObject().apply {
            put("TableName", tableName)
            put("BackupName", backupName)
        }
        val resp = invokeAction("CreateBackup", body)
        return resp.optJSONObject("BackupDetails")?.optString("BackupArn")
    }

    private fun fetchAllBackupSummaries(): List<JSONObject> {
        val all = mutableListOf<JSONObject>()
        var lastEvaluatedArn: String? = null
        do {
            val body = JSONObject().put("TableName", tableName)
            if (lastEvaluatedArn != null) {
                body.put("ExclusiveStartBackupArn", lastEvaluatedArn)
            }
            val resp = invokeAction("ListBackups", body)
            val summaries = resp.optJSONArray("BackupSummaries")
            if (summaries != null) {
                for (i in 0 until summaries.length()) {
                    all += summaries.getJSONObject(i)
                }
            }
            lastEvaluatedArn = resp.optString("LastEvaluatedBackupArn", "").ifEmpty { null }
        } while (lastEvaluatedArn != null)
        return all
    }

    override fun listBackups(name: String?): List<TableBackup> {
        val summaries = fetchAllBackupSummaries()
        return summaries
            .asSequence()
            .filter { it.optString("BackupStatus") == "AVAILABLE" }
            .filter { summary ->
                val bkpName = summary.optString("BackupName", "")
                name.isNullOrEmpty() || bkpName.startsWith(name)
            }
            .map { summary ->
                TableBackup(
                    name = summary.optString("BackupName", ""),
                    id = summary.optString("BackupArn", ""),
                    createdEpochMillis = parseBackupCreationEpochMillis(summary)
                )
            }
            .sortedWith(
                compareByDescending<TableBackup> { it.createdEpochMillis != null }
                    .thenByDescending { it.createdEpochMillis ?: 0L }
            )
            .toList()
    }

    override fun restoreTable(backupName: String?): String? {
        val latest = listBackups(backupName).firstOrNull() ?: return null
        return restoreTableById(latest.id)
    }

    override fun restoreTableById(backupId: String): String? {
        if (backupId.isBlank()) return null
        if (hasTable()) {
            invokeAction("DeleteTable", JSONObject().put("TableName", tableName))
            waitUntilTableNotExists(tableName)
        }
        invokeAction(
            "RestoreTableFromBackup",
            JSONObject()
                .put("TargetTableName", tableName)
                .put("BackupArn", backupId)
        )
        waitUntilTableActive(tableName, timeoutMs = 300_000L)
        return backupId
    }

    override fun cleanupTableBackups(backupName: String) {
        val summaries = fetchAllBackupSummaries()
        for (summary in summaries) {
            if (summary.optString("BackupName") == backupName) {
                val arn = summary.optString("BackupArn")
                if (arn.isNotBlank()) {
                    invokeAction("DeleteBackup", JSONObject().put("BackupArn", arn))
                }
            }
        }
    }

    private fun parseBackupCreationEpochMillis(summary: JSONObject): Long? {
        if (!summary.has("BackupCreationDateTime") || summary.isNull("BackupCreationDateTime")) {
            return null
        }
        val raw = summary.opt("BackupCreationDateTime")
        return when (raw) {
            is Number -> (raw.toDouble() * 1000.0).toLong()
            is String -> raw.toDoubleOrNull()?.let { (it * 1000.0).toLong() }
            else -> null
        }
    }

    override fun insertRecord(
        secret: Secret,
        memPassword: String,
        salt: String,
        timestamp: String
    ) {
        val encrypted = Secret(
            domain = secret.domain,
            access = secret.access,
            userId = CryptUtils.encrypt(secret.userId, memPassword, salt),
            password = CryptUtils.encrypt(secret.password, memPassword, salt),
            info = CryptUtils.encryptInfo(secret.info, memPassword, salt),
            timestamp = timestamp
        )
        insertEncryptedRecord(encrypted, timestamp)
    }

    override fun insertEncryptedRecord(secret: Secret, timestamp: String) {
        val item = encodeSecretToDynamoItem(secret.copy(timestamp = timestamp))
        val body = JSONObject().apply {
            put("TableName", tableName)
            put("Item", item)
        }
        invokeAction("PutItem", body)
    }

    override fun getRecord(domain: String, access: String): Secret? {
        val body = JSONObject().apply {
            put("TableName", tableName)
            put(
                "Key",
                JSONObject().apply {
                    put("domain", sAttr(domain))
                    put("access", sAttr(access))
                }
            )
        }
        val resp = invokeAction("GetItem", body)
        val item = resp.optJSONObject("Item") ?: return null
        return decodeDynamoItemToSecret(item)
    }

    override fun updateRecordInfoDictionary(
        domain: String,
        access: String,
        encryptedInfo: Map<String, String>,
        timestamp: String
    ) {
        val body = JSONObject().apply {
            put("TableName", tableName)
            put(
                "Key",
                JSONObject().apply {
                    put("domain", sAttr(domain))
                    put("access", sAttr(access))
                }
            )
            put(
                "ExpressionAttributeNames",
                JSONObject().apply {
                    put("#domain", "domain")
                    put("#access", "access")
                    put("#info", "info")
                    put("#timestamp", "timestamp")
                }
            )
            put(
                "ExpressionAttributeValues",
                JSONObject().apply {
                    put(":domain", sAttr(domain))
                    put(":access", sAttr(access))
                    put(":info", mapAttr(encryptedInfo))
                    put(":ts", sAttr(timestamp))
                }
            )
            put("UpdateExpression", "SET #info = :info, #timestamp = :ts")
            put("ConditionExpression", "#domain = :domain AND #access = :access")
        }
        invokeAction("UpdateItem", body)
    }

    override fun deleteRecord(domain: String, access: String) {
        val body = JSONObject().apply {
            put("TableName", tableName)
            put(
                "Key",
                JSONObject().apply {
                    put("domain", sAttr(domain))
                    put("access", sAttr(access))
                }
            )
        }
        invokeAction("DeleteItem", body)
    }

    override fun queryRecords(domain: String?): List<SecretKey> {
        val results = mutableListOf<SecretKey>()
        var lastEvaluatedKey: JSONObject? = null
        do {
            val resp = if (domain != null) {
                val body = JSONObject().apply {
                    put("TableName", tableName)
                    put("KeyConditionExpression", "#d = :d")
                    put("ExpressionAttributeNames", JSONObject().put("#d", "domain").put("#a", "access"))
                    put("ExpressionAttributeValues", JSONObject().put(":d", sAttr(domain)))
                    put("ProjectionExpression", "#d, #a")
                    if (lastEvaluatedKey != null) {
                        put("ExclusiveStartKey", lastEvaluatedKey)
                    }
                }
                invokeAction("Query", body)
            } else {
                val body = JSONObject().apply {
                    put("TableName", tableName)
                    put("ExpressionAttributeNames", JSONObject().put("#d", "domain").put("#a", "access"))
                    put("ProjectionExpression", "#d, #a")
                    if (lastEvaluatedKey != null) {
                        put("ExclusiveStartKey", lastEvaluatedKey)
                    }
                }
                invokeAction("Scan", body)
            }

            val items = resp.optJSONArray("Items")
            if (items != null) {
                for (i in 0 until items.length()) {
                    val item = items.getJSONObject(i)
                    val d = readSAttr(item, "domain")
                    val a = readSAttr(item, "access")
                    if (d.isNotEmpty() || a.isNotEmpty()) {
                        results += SecretKey(domain = d, access = a)
                    }
                }
            }
            lastEvaluatedKey = resp.optJSONObject("LastEvaluatedKey")
        } while (lastEvaluatedKey != null)

        results.sort()
        return results
    }

    private fun invokeAction(action: String, payloadJson: JSONObject): JSONObject {
        if (!credentials.isComplete) {
            throw AwsDynamoException(0, "ConfigurationError", "AWS credentials and region are not configured")
        }

        val payloadBytes = payloadJson.toString().toByteArray(StandardCharsets.UTF_8)
        val url = endpointUrl
        val hostHeader = if (url.port != -1 && url.port != url.defaultPort) {
            "${url.host}:${url.port}"
        } else {
            url.host
        }
        val extraHeaders = mapOf(
            "Content-Type" to CONTENT_TYPE,
            "X-Amz-Target" to "$TARGET_PREFIX$action"
        )

        var lastError: Exception? = null
        for (attempt in 1..MAX_REPEAT) {
            try {
                val signed = AwsSigV4Signer.signRequest(
                    method = "POST",
                    host = hostHeader,
                    canonicalUri = url.path.ifEmpty { "/" },
                    service = "dynamodb",
                    region = credentials.region.trim(),
                    accessKeyId = credentials.accessKeyId.trim(),
                    secretAccessKey = credentials.secretAccessKey.trim(),
                    extraHeaders = extraHeaders,
                    payload = payloadBytes
                )

                val conn = (url.openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = CONNECT_TIMEOUT_MS
                    readTimeout = READ_TIMEOUT_MS
                    doOutput = true
                    useCaches = false
                    for ((k, v) in signed.headers) {
                        setRequestProperty(k, v)
                    }
                }

                conn.outputStream.use { out ->
                    out.write(payloadBytes)
                }

                val code = conn.responseCode
                val responseText = try {
                    val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                    stream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() } ?: ""
                } finally {
                    conn.disconnect()
                }

                if (code in 200..299) {
                    return if (responseText.isBlank()) JSONObject() else JSONObject(responseText)
                }

                val parsedError = parseDynamoError(code, responseText)
                if (code >= 500 && attempt < MAX_REPEAT) {
                    lastError = parsedError
                    Thread.sleep(300L * attempt)
                    continue
                }
                throw parsedError
            } catch (e: AwsDynamoException) {
                throw e
            } catch (e: IOException) {
                lastError = e
                if (attempt < MAX_REPEAT) {
                    Thread.sleep(300L * attempt)
                    continue
                }
                throw AwsDynamoException(0, "NetworkError", e.message ?: "Network failure connecting to AWS DynamoDB")
            }
        }
        throw lastError ?: AwsDynamoException(0, "UnknownError", "DynamoDB request failed")
    }

    internal fun parseDynamoError(statusCode: Int, responseBody: String): AwsDynamoException {
        return try {
            val obj = JSONObject(responseBody)
            val rawType = obj.optString("__type", "DynamoDBError")
            val shortType = rawType.substringAfterLast('#')
            val msg = obj.optString("message").ifBlank {
                obj.optString("Message").ifBlank { responseBody.ifBlank { "HTTP $statusCode" } }
            }
            AwsDynamoException(statusCode, shortType, msg)
        } catch (_: Exception) {
            AwsDynamoException(statusCode, "HTTP$statusCode", responseBody.ifBlank { "HTTP $statusCode" })
        }
    }

    internal fun encodeSecretToDynamoItem(secret: Secret): JSONObject {
        return JSONObject().apply {
            put("domain", sAttr(secret.domain))
            put("access", sAttr(secret.access))
            put("uid", sAttr(secret.userId))
            put("pwd", sAttr(secret.password))
            put("info", mapAttr(secret.info))
            put("timestamp", sAttr(secret.timestamp))
        }
    }

    internal fun decodeDynamoItemToSecret(item: JSONObject): Secret {
        val infoMap = LinkedHashMap<String, String>()
        val infoObj = item.optJSONObject("info")?.optJSONObject("M")
        if (infoObj != null) {
            val keys = infoObj.keys()
            while (keys.hasNext()) {
                val key = keys.next()
                val attrVal = infoObj.optJSONObject(key)
                if (attrVal != null) {
                    infoMap[key] = attrVal.optString("S", attrVal.optString("N", ""))
                }
            }
        }
        return Secret(
            domain = readSAttr(item, "domain"),
            access = readSAttr(item, "access"),
            userId = readSAttr(item, "uid"),
            password = readSAttr(item, "pwd"),
            info = infoMap,
            timestamp = readSAttr(item, "timestamp")
        )
    }

    private fun sAttr(value: String): JSONObject = JSONObject().put("S", value)

    private fun mapAttr(map: Map<String, String>): JSONObject {
        val inner = JSONObject()
        for ((k, v) in map) {
            inner.put(k, sAttr(v))
        }
        return JSONObject().put("M", inner)
    }

    private fun readSAttr(item: JSONObject, key: String): String {
        return item.optJSONObject(key)?.optString("S", "") ?: ""
    }
}
