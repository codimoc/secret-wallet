package uk.prismoid.secretwallet.storage

import uk.prismoid.secretwallet.model.Secret
import uk.prismoid.secretwallet.model.SecretKey
import uk.prismoid.secretwallet.model.TableBackup
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter

/**
 * Storage abstraction matching secretwallet/storage/table.py.
 */
interface SecretTable {
    fun hasTable(tableName: String? = null): Boolean
    fun createTable(tableName: String? = null)
    fun dropTable()
    fun backupTable(backupName: String = "backup"): String?
    fun restoreTable(backupName: String? = null): String?
    fun restoreTableById(backupId: String): String?
    fun listBackups(name: String? = null): List<TableBackup>
    fun cleanupTableBackups(backupName: String)

    fun insertRecord(
        secret: Secret,
        memPassword: String,
        salt: String,
        timestamp: String = isoNow()
    )

    fun insertEncryptedRecord(
        secret: Secret,
        timestamp: String = isoNow()
    )

    fun getRecord(domain: String, access: String): Secret?

    fun updateRecordInfoDictionary(
        domain: String,
        access: String,
        encryptedInfo: Map<String, String>,
        timestamp: String = isoNow()
    )

    fun deleteRecord(domain: String, access: String)

    fun queryRecords(domain: String? = null): List<SecretKey>

    companion object {
        fun isoNow(): String = LocalDateTime.now().format(DateTimeFormatter.ISO_LOCAL_DATE_TIME)
    }
}
