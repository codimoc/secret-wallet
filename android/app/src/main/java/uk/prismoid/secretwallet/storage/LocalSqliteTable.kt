package uk.prismoid.secretwallet.storage

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import org.json.JSONObject
import uk.prismoid.secretwallet.crypto.CryptUtils
import uk.prismoid.secretwallet.model.Secret
import uk.prismoid.secretwallet.model.SecretKey
import uk.prismoid.secretwallet.model.WalletConstants
import java.io.File

/**
 * Local SQLite storage matching secretwallet/storage/local_sqlite.py schema and JSON info format.
 */
class LocalSqliteTable(
    private val context: Context,
    private val tableName: String
) : SecretTable {

    private val dbHelper = WalletDbHelper(context)

    private fun quotedTable(name: String? = null): String {
        val raw = (name ?: tableName).replace("]", "").replace("[", "")
        require(raw.isNotBlank()) { "Table name cannot be blank" }
        return "[$raw]"
    }

    override fun hasTable(tableName: String?): Boolean {
        val target = tableName ?: this.tableName
        val db = dbHelper.readableDatabase
        db.rawQuery(
            "SELECT count(1) FROM sqlite_master WHERE type = 'table' AND name = ?",
            arrayOf(target)
        ).use { cursor ->
            return cursor.moveToFirst() && cursor.getInt(0) == 1
        }
    }

    override fun createTable(tableName: String?) {
        val target = tableName ?: this.tableName
        if (hasTable(target)) return
        val db = dbHelper.writableDatabase
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS ${quotedTable(target)} (
                domain TEXT NOT NULL,
                access TEXT NOT NULL,
                uid TEXT,
                pwd TEXT,
                info TEXT,
                timestamp TEXT,
                PRIMARY KEY (domain, access)
            );
            """.trimIndent()
        )
    }

    override fun dropTable() {
        val db = dbHelper.writableDatabase
        db.execSQL("DROP TABLE IF EXISTS ${quotedTable()};")
    }

    override fun backupTable(backupName: String): String {
        val dbFile = context.getDatabasePath(WalletConstants.SQLITE_DB_NAME)
        val backupDir = File(context.filesDir, "backups").apply { mkdirs() }
        val safeName = backupName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        val destFile = File(backupDir, "$safeName.sqlite")
        if (dbFile.exists()) {
            dbFile.copyTo(destFile, overwrite = true)
        }
        return destFile.absolutePath
    }

    override fun cleanupTableBackups(backupName: String) {
        val backupDir = File(context.filesDir, "backups")
        val safeName = backupName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        val destFile = File(backupDir, "$safeName.sqlite")
        if (destFile.exists()) {
            destFile.delete()
        }
    }

    override fun insertRecord(
        secret: Secret,
        memPassword: String,
        salt: String,
        timestamp: String
    ) {
        createTable()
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
        createTable()
        val db = dbHelper.writableDatabase
        val values = ContentValues().apply {
            put("domain", secret.domain)
            put("access", secret.access)
            put("uid", secret.userId)
            put("pwd", secret.password)
            put("info", mapToJson(secret.info))
            put("timestamp", timestamp)
        }
        db.insertWithOnConflict(quotedTable(), null, values, SQLiteDatabase.CONFLICT_REPLACE)
    }

    override fun getRecord(domain: String, access: String): Secret? {
        if (!hasTable()) return null
        val db = dbHelper.readableDatabase
        db.rawQuery(
            "SELECT domain, access, uid, pwd, info, timestamp FROM ${quotedTable()} WHERE domain = ? AND access = ?;",
            arrayOf(domain, access)
        ).use { cursor ->
            if (!cursor.moveToFirst()) return null
            return Secret(
                domain = cursor.getString(0),
                access = cursor.getString(1),
                userId = cursor.getString(2) ?: "",
                password = cursor.getString(3) ?: "",
                info = jsonToMap(cursor.getString(4)),
                timestamp = cursor.getString(5) ?: ""
            )
        }
    }

    override fun updateRecordInfoDictionary(
        domain: String,
        access: String,
        encryptedInfo: Map<String, String>,
        timestamp: String
    ) {
        if (!hasTable()) return
        val db = dbHelper.writableDatabase
        val values = ContentValues().apply {
            put("info", mapToJson(encryptedInfo))
            put("timestamp", timestamp)
        }
        db.update(
            quotedTable(),
            values,
            "domain = ? AND access = ?",
            arrayOf(domain, access)
        )
    }

    override fun deleteRecord(domain: String, access: String) {
        if (!hasTable()) return
        val db = dbHelper.writableDatabase
        db.delete(
            quotedTable(),
            "domain = ? AND access = ?",
            arrayOf(domain, access)
        )
    }

    override fun queryRecords(domain: String?): List<SecretKey> {
        if (!hasTable()) return emptyList()
        val db = dbHelper.readableDatabase
        val results = mutableListOf<SecretKey>()
        val cursor = if (domain != null) {
            db.rawQuery(
                "SELECT domain, access FROM ${quotedTable()} WHERE domain = ?;",
                arrayOf(domain)
            )
        } else {
            db.rawQuery("SELECT domain, access FROM ${quotedTable()};", null)
        }
        cursor.use { c ->
            while (c.moveToNext()) {
                results += SecretKey(domain = c.getString(0), access = c.getString(1))
            }
        }
        results.sort()
        return results
    }

    private fun mapToJson(map: Map<String, String>): String {
        val obj = JSONObject()
        for ((k, v) in map) {
            obj.put(k, v)
        }
        return obj.toString()
    }

    private fun jsonToMap(raw: String?): Map<String, String> {
        if (raw.isNullOrBlank()) return emptyMap()
        val obj = JSONObject(raw)
        val result = LinkedHashMap<String, String>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            result[k] = obj.optString(k, "")
        }
        return result
    }

    private class WalletDbHelper(context: Context) :
        SQLiteOpenHelper(context, WalletConstants.SQLITE_DB_NAME, null, 1) {
        override fun onCreate(db: SQLiteDatabase) {
            // Tables are created lazily via createTable() so custom table names work cleanly.
        }

        override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
            // No schema migrations yet.
        }
    }
}
