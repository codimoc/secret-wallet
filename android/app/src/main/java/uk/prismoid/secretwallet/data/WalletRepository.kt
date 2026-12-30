package uk.prismoid.secretwallet.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uk.prismoid.secretwallet.crypto.CryptUtils
import uk.prismoid.secretwallet.crypto.PasswordPolicy
import uk.prismoid.secretwallet.model.Secret
import uk.prismoid.secretwallet.model.SecretKey
import uk.prismoid.secretwallet.model.TableBackup
import uk.prismoid.secretwallet.model.WalletConfig
import uk.prismoid.secretwallet.model.WalletConstants
import uk.prismoid.secretwallet.storage.SecretTable

/**
 * High-level repository mirroring secretwallet/utils/dbutils.py operations,
 * running all storage and PBKDF2/Fernet crypto work safely on Dispatchers.IO / Default.
 * This is the manager of the SecretTable (independently of the table implementation, AWS or other).
 * It contains all the high level query operation on the table
 */
class WalletRepository(
    private val tableProvider: (WalletConfig) -> SecretTable, //lambda to get the secret table
    private val configProvider: () -> WalletConfig //lambda to get the configuration
) {

    data class ImportResult(
        val importedCount: Int,
        val skippedCount: Int
    )

    data class ReconfProgress(
        val current: Int,
        val total: Int,
        val domain: String,
        val access: String
    )

    data class ReconfResult(
        val succeeded: Int,
        val failed: List<String>,
        val backupId: String?
    )

    /***
     * This is the function to retrieve the secret table
     */
    private fun currentTable(): SecretTable = tableProvider(configProvider())
    private fun currentSalt(): String {
        val salt = configProvider().saltKey
        require(salt.isNotBlank()) { "Device encryption key is not configured" }
        return salt
    }

    suspend fun ensureTableExists() = withContext(Dispatchers.IO) {
        currentTable().createTable()
    }

    suspend fun testConnection(configOverride: WalletConfig? = null): Boolean = withContext(Dispatchers.IO) {
        val cfg = configOverride ?: configProvider()
        val table = tableProvider(cfg)
        table.hasTable(cfg.tableName)
    }

    suspend fun createTableForConfig(config: WalletConfig) = withContext(Dispatchers.IO) {
        tableProvider(config).createTable(config.tableName)
    }

    suspend fun listSecrets(domain: String? = null): List<SecretKey> = withContext(Dispatchers.IO) {
        val table = currentTable() //get the SecretTable handle
        table.createTable() //allocate the table on the remote storage using the handle. Returns if it is already allocated
        table.queryRecords(domain) //high level operation
    }

    suspend fun queryByPattern(pattern: String): List<SecretKey> {
        val all = listSecrets(null)
        if (pattern.isBlank()) return all
        val needle = pattern.lowercase()
        return all.filter {
            it.domain.lowercase().contains(needle) || it.access.lowercase().contains(needle)
        }
    }

    suspend fun getSecret(domain: String, access: String, memPassword: String): Secret? =
        withContext(Dispatchers.IO) {
            val encrypted = currentTable().getRecord(domain, access) ?: return@withContext null
            decryptSecret(encrypted, memPassword, currentSalt())
        }

    suspend fun saveSecret(
        secret: Secret,
        memPassword: String
    ) = withContext(Dispatchers.IO) {
        val table = currentTable()
        table.createTable()
        table.insertRecord(secret, memPassword, currentSalt(), SecretTable.isoNow())
    }

    suspend fun renameSecret(
        domain: String,
        access: String,
        newDomain: String,
        newAccess: String
    ) = withContext(Dispatchers.IO) {
        val table = currentTable()
        val existing = table.getRecord(domain, access)
            ?: throw NoSuchElementException("Could not find secret ($domain, $access)")
        val renamed = existing.copy(domain = newDomain, access = newAccess)
        table.insertEncryptedRecord(renamed, SecretTable.isoNow())
        table.deleteRecord(domain, access)
    }

    suspend fun deleteSecret(domain: String, access: String) = withContext(Dispatchers.IO) {
        currentTable().deleteRecord(domain, access)
    }

    suspend fun deleteDomain(domain: String) = withContext(Dispatchers.IO) {
        val table = currentTable()
        val items = table.queryRecords(domain)
        for (item in items) {
            table.deleteRecord(item.domain, item.access)
        }
    }

    suspend fun deleteInfoKey(domain: String, access: String, infoKey: String) =
        withContext(Dispatchers.IO) {
            val table = currentTable()
            val existing = table.getRecord(domain, access)
                ?: throw NoSuchElementException("Could not find secret ($domain, $access)")
            val updatedInfo = existing.info.toMutableMap().apply { remove(infoKey) }
            table.updateRecordInfoDictionary(domain, access, updatedInfo, SecretTable.isoNow())
        }

    suspend fun exportJson(decrypt: Boolean, memPassword: String?): String =
        withContext(Dispatchers.IO) {
            val table = currentTable()
            val keys = table.queryRecords(null)
            val salt = if (decrypt) currentSalt() else ""
            val records = mutableListOf<Secret>()
            for (k in keys) {
                val enc = table.getRecord(k.domain, k.access) ?: continue
                records += if (decrypt) {
                    decryptSecret(enc, requireNotNull(memPassword), salt)
                } else {
                    enc
                }
            }
            BackupSerializer.toJson(records)
        }

    suspend fun dumpPlainText(memPassword: String): String = withContext(Dispatchers.IO) {
        val table = currentTable()
        val keys = table.queryRecords(null)
        val salt = currentSalt()
        val decrypted = mutableListOf<Secret>()
        for (k in keys) {
            val enc = table.getRecord(k.domain, k.access) ?: continue
            decrypted += decryptSecret(enc, memPassword, salt)
        }
        BackupSerializer.toPlainTextDump(decrypted)
    }

    /**
     * Imports secrets from a backup JSON string.
     * Matches Python `load`: does not overwrite existing (domain, access) secrets.
     */
    suspend fun importJson(
        jsonText: String,
        isDecrypted: Boolean,
        memPassword: String?
    ): ImportResult = withContext(Dispatchers.IO) {
        val table = currentTable()
        table.createTable()
        val items = BackupSerializer.fromJson(jsonText)
        val salt = if (isDecrypted) currentSalt() else ""
        var imported = 0
        var skipped = 0
        for (item in items) {
            val existing = table.getRecord(item.domain, item.access)
            if (existing != null) {
                skipped++
                continue
            }
            val ts = item.timestamp.ifBlank { SecretTable.isoNow() }
            if (isDecrypted) {
                table.insertRecord(item, requireNotNull(memPassword), salt, ts)
            } else {
                table.insertEncryptedRecord(item, ts)
            }
            imported++
        }
        ImportResult(importedCount = imported, skippedCount = skipped)
    }

    /**
     * Creates a native table backup on the configured storage (mirrors `secret_wallet backup`).
     * Defaults to backup name "backup" when [backupName] is null or blank.
     */
    suspend fun backupTable(backupName: String? = null): String? = withContext(Dispatchers.IO) {
        val effectiveName = backupName?.trim().takeUnless { it.isNullOrEmpty() } ?: "backup"
        currentTable().backupTable(effectiveName)
    }

    /**
     * Lists available table backups newest-first, optionally filtered by [namePrefix]
     * (mirrors `secret_wallet blist`).
     */
    suspend fun listBackups(namePrefix: String? = null): List<TableBackup> =
        withContext(Dispatchers.IO) {
            val filter = namePrefix?.trim()?.takeIf { it.isNotEmpty() }
            currentTable().listBackups(filter)
        }

    /**
     * Restores the table from the most recent backup matching [backupName] prefix, or the
     * most recent backup overall if null/blank (mirrors `secret_wallet restore`).
     */
    suspend fun restoreTable(backupName: String? = null): String? = withContext(Dispatchers.IO) {
        val filter = backupName?.trim()?.takeIf { it.isNotEmpty() }
        currentTable().restoreTable(filter)
    }

    /**
     * Restores the table from a specific backup identifier (ARN on AWS, file path on SQLite).
     */
    suspend fun restoreTableById(backupId: String): String? = withContext(Dispatchers.IO) {
        currentTable().restoreTableById(backupId)
    }

    /**
     * Re-encrypts all secrets with a new memorable password (mirrors `reconf -m`).
     */
    suspend fun reconfMemorablePassword(
        oldMemPassword: String,
        newMemPassword: String,
        onProgress: (ReconfProgress) -> Unit = {}
    ): ReconfResult = withContext(Dispatchers.IO) {
        val table = currentTable()
        val salt = currentSalt()
        val keys = table.queryRecords(null)
        val backupId = runCatching { table.backupTable("backup") }.getOrNull()
        val failed = mutableListOf<String>()
        var succeeded = 0

        keys.forEachIndexed { idx, key ->
            onProgress(ReconfProgress(idx + 1, keys.size, key.domain, key.access))
            try {
                val enc = table.getRecord(key.domain, key.access)
                    ?: throw NoSuchElementException("Missing record")
                val plain = decryptSecret(enc, oldMemPassword, salt)
                val tempAccess = "${key.domain}${WalletConstants.RECONF_SEPARATOR}${key.access}"
                table.insertRecord(
                    plain.copy(domain = "I", access = tempAccess),
                    newMemPassword,
                    salt,
                    SecretTable.isoNow()
                )
                renameInTable(table, key.domain, key.access, "D", tempAccess)
                renameInTable(table, "I", tempAccess, key.domain, key.access)
                table.deleteRecord("D", tempAccess)
                succeeded++
            } catch (e: Exception) {
                failed += "${key.domain} / ${key.access}: ${e.message ?: "error"}"
            }
        }
        ReconfResult(succeeded = succeeded, failed = failed, backupId = backupId)
    }

    /**
     * Re-encrypts all secrets with a new device password / salt key (mirrors `reconf -d`).
     * Returns the new encrypted salt key on completion so caller can persist it.
     */
    suspend fun reconfDevicePassword(
        memPassword: String,
        newDevicePassword: String,
        onNewSaltReady: (String) -> Unit,
        onProgress: (ReconfProgress) -> Unit = {}
    ): ReconfResult = withContext(Dispatchers.IO) {
        val table = currentTable()
        val oldSalt = currentSalt()
        val newSalt = CryptUtils.encryptKey(newDevicePassword)
        val keys = table.queryRecords(null)
        val backupId = runCatching { table.backupTable("backup") }.getOrNull()
        val failed = mutableListOf<String>()
        var succeeded = 0

        keys.forEachIndexed { idx, key ->
            onProgress(ReconfProgress(idx + 1, keys.size, key.domain, key.access))
            try {
                val enc = table.getRecord(key.domain, key.access)
                    ?: throw NoSuchElementException("Missing record")
                val plain = decryptSecret(enc, memPassword, oldSalt)
                val tempAccess = "${key.domain}${WalletConstants.RECONF_SEPARATOR}${key.access}"
                table.insertRecord(
                    plain.copy(domain = "I", access = tempAccess),
                    memPassword,
                    newSalt,
                    SecretTable.isoNow()
                )
                renameInTable(table, key.domain, key.access, "D", tempAccess)
                renameInTable(table, "I", tempAccess, key.domain, key.access)
                table.deleteRecord("D", tempAccess)
                succeeded++
            } catch (e: Exception) {
                failed += "${key.domain} / ${key.access}: ${e.message ?: "error"}"
            }
        }
        if (failed.isEmpty() || succeeded > 0) {
            onNewSaltReady(newSalt)
        }
        ReconfResult(succeeded = succeeded, failed = failed, backupId = backupId)
    }

    /**
     * Derives and applies a new device encryption salt key without re-encrypting any secrets
     * in the table (mirrors `conf -dp`).
     *
     * Intended for multi-device setups where another device sharing the same table has already
     * re-encrypted all secrets with the new device password via `reconf -d`.
     */
    suspend fun configureDevicePassword(
        newDevicePassword: String,
        onNewSaltReady: (String) -> Unit
    ): String = withContext(Dispatchers.Default) {
        val check = PasswordPolicy.validate(newDevicePassword)
        require(check.isValid) { check.firstError ?: "Invalid device password" }
        val newSalt = CryptUtils.encryptKey(newDevicePassword)
        onNewSaltReady(newSalt)
        newSalt
    }

    private fun renameInTable(
        table: SecretTable,
        fromDomain: String,
        fromAccess: String,
        toDomain: String,
        toAccess: String
    ) {
        val record = table.getRecord(fromDomain, fromAccess)
            ?: throw NoSuchElementException("Missing ($fromDomain, $fromAccess)")
        table.insertEncryptedRecord(record.copy(domain = toDomain, access = toAccess), SecretTable.isoNow())
        table.deleteRecord(fromDomain, fromAccess)
    }

    private fun decryptSecret(encrypted: Secret, memPassword: String, salt: String): Secret {
        return Secret(
            domain = encrypted.domain,
            access = encrypted.access,
            userId = CryptUtils.decrypt(encrypted.userId, memPassword, salt),
            password = CryptUtils.decrypt(encrypted.password, memPassword, salt),
            info = CryptUtils.decryptInfo(encrypted.info, memPassword, salt),
            timestamp = encrypted.timestamp
        )
    }
}
