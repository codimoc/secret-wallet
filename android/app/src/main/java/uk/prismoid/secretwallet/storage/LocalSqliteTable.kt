package uk.prismoid.secretwallet.storage

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import org.json.JSONObject
import uk.prismoid.secretwallet.crypto.CryptUtils
import uk.prismoid.secretwallet.model.Secret
import uk.prismoid.secretwallet.model.SecretKey
import uk.prismoid.secretwallet.model.TableBackup
import uk.prismoid.secretwallet.model.WalletConstants
import java.io.File
import java.io.FileNotFoundException
import java.nio.file.Files
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter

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

    private fun dbFile(): File = context.getDatabasePath(WalletConstants.SQLITE_DB_NAME)

    private fun backupDir(): File = File(context.filesDir, BACKUPS_DIR_NAME)

    override fun backupTable(backupName: String): String {
        val db = dbFile()
        dbHelper.close()
        return backupDatabaseFile(db, backupDir(), backupName)
    }

    override fun listBackups(name: String?): List<TableBackup> {
        return listBackupFiles(dbFile(), backupDir(), name)
    }

    override fun restoreTable(backupName: String?): String? {
        val latest = listBackups(backupName).firstOrNull() ?: return null
        return restoreTableById(latest.id)
    }

    override fun restoreTableById(backupId: String): String? {
        val backupFile = File(backupId)
        if (!backupFile.isFile) return null
        dbHelper.close()
        return restoreDatabaseFile(backupFile, dbFile())
    }

    override fun cleanupTableBackups(backupName: String) {
        cleanupBackupFiles(dbFile(), backupDir(), backupName)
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

    companion object {
        private const val BACKUPS_DIR_NAME = "backups"
        private const val SQLITE_SUFFIX = ".sqlite"
        private val BACKUP_TS_FORMAT: DateTimeFormatter =
            DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss_SSSSSS")

        private fun sanitizeBackupName(backupName: String): String {
            return backupName.trim().ifEmpty { "backup" }.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        }

        internal fun backupDatabaseFile(
            dbFile: File,
            backupDir: File,
            backupName: String = "backup",
            now: LocalDateTime = LocalDateTime.now()
        ): String {
            if (!dbFile.exists()) {
                throw FileNotFoundException("Database file not found: ${dbFile.absolutePath}")
            }
            backupDir.mkdirs()
            val safeName = sanitizeBackupName(backupName)
            val timestamp = now.format(BACKUP_TS_FORMAT)
            var destFile = File(backupDir, "${safeName}_${timestamp}$SQLITE_SUFFIX")
            var counter = 1
            while (destFile.exists()) {
                destFile = File(backupDir, "${safeName}_${timestamp}_${counter}$SQLITE_SUFFIX")
                counter++
            }
            dbFile.copyTo(destFile, overwrite = false)
            return destFile.absolutePath
        }

        internal fun listBackupFiles(
            dbFile: File,
            backupDir: File,
            namePrefix: String? = null
        ): List<TableBackup> {
            if (!backupDir.isDirectory) return emptyList()
            val dbCanonical = runCatching { dbFile.canonicalFile }.getOrElse { dbFile.absoluteFile }
            val entries = backupDir.listFiles() ?: return emptyList()

            data class SortableBackup(
                val mtimeNanos: Long,
                val path: String,
                val backup: TableBackup
            )

            val matched = mutableListOf<SortableBackup>()
            for (file in entries) {
                if (!file.isFile || !file.name.endsWith(SQLITE_SUFFIX)) continue
                val fileCanonical = runCatching { file.canonicalFile }.getOrElse { file.absoluteFile }
                if (fileCanonical == dbCanonical) continue

                val baseName = file.name.removeSuffix(SQLITE_SUFFIX)
                if (namePrefix.isNullOrEmpty() || baseName.startsWith(namePrefix)) {
                    val lastModified = runCatching { Files.getLastModifiedTime(file.toPath()) }.getOrNull()
                    val mtimeNanos = lastModified?.to(java.util.concurrent.TimeUnit.NANOSECONDS)
                        ?: (file.lastModified() * 1_000_000L)
                    val createdMillis = lastModified?.toMillis() ?: file.lastModified()
                    matched += SortableBackup(
                        mtimeNanos = mtimeNanos,
                        path = file.absolutePath,
                        backup = TableBackup(
                            name = baseName,
                            id = file.absolutePath,
                            createdEpochMillis = createdMillis
                        )
                    )
                }
            }
            matched.sortWith(
                compareByDescending<SortableBackup> { it.mtimeNanos }
                    .thenByDescending { it.path }
            )
            return matched.map { it.backup }
        }

        internal fun restoreDatabaseFile(backupFile: File, dbFile: File): String {
            if (!backupFile.isFile) {
                throw FileNotFoundException("Backup file not found: ${backupFile.absolutePath}")
            }
            dbFile.parentFile?.mkdirs()
            // Remove SQLite sidecar journal/WAL files so stale transactions are not replayed
            listOf("-wal", "-shm", "-journal").forEach { suffix ->
                val sidecar = File("${dbFile.absolutePath}$suffix")
                if (sidecar.exists()) sidecar.delete()
            }
            backupFile.copyTo(dbFile, overwrite = true)
            return backupFile.absolutePath
        }

        internal fun cleanupBackupFiles(
            dbFile: File,
            backupDir: File,
            backupName: String
        ) {
            if (!backupDir.isDirectory) return
            val dbCanonical = runCatching { dbFile.canonicalFile }.getOrElse { dbFile.absoluteFile }
            val safeName = sanitizeBackupName(backupName)
            val pattern = Regex("^${Regex.escape(safeName)}(?:_\\d{8}_\\d{6}_\\d{6}(?:_\\d+)?)?\\.sqlite$")
            val entries = backupDir.listFiles() ?: return
            for (file in entries) {
                if (!file.isFile) continue
                val fileCanonical = runCatching { file.canonicalFile }.getOrElse { file.absoluteFile }
                if (fileCanonical == dbCanonical) continue
                if (pattern.matches(file.name)) {
                    file.delete()
                }
            }
        }
    }
}
