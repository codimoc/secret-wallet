package uk.prismoid.secretwallet.data

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import uk.prismoid.secretwallet.crypto.CryptUtils
import uk.prismoid.secretwallet.crypto.InvalidTokenException
import uk.prismoid.secretwallet.model.Secret
import uk.prismoid.secretwallet.model.SecretKey
import uk.prismoid.secretwallet.model.TableBackup
import uk.prismoid.secretwallet.model.WalletConfig
import uk.prismoid.secretwallet.storage.SecretTable

class WalletRepositoryTest {

    private class InMemorySecretTable : SecretTable {
        val rows = LinkedHashMap<Pair<String, String>, Secret>()
        private val snapshots = mutableListOf<Pair<TableBackup, Map<Pair<String, String>, Secret>>>()
        private var nextBackupSeq = 1L
        var created = false
        var lastBackup: String? = null

        override fun hasTable(tableName: String?): Boolean = created
        override fun createTable(tableName: String?) { created = true }
        override fun dropTable() { rows.clear(); created = false }
        override fun backupTable(backupName: String): String {
            lastBackup = backupName
            val seq = nextBackupSeq++
            val id = "bkp://$backupName/$seq"
            val backup = TableBackup(name = backupName, id = id, createdEpochMillis = 1_700_000_000_000L + seq * 1_000L)
            snapshots += backup to LinkedHashMap(rows)
            return id
        }
        override fun listBackups(name: String?): List<TableBackup> {
            return snapshots
                .map { it.first }
                .filter { name.isNullOrEmpty() || it.name.startsWith(name) }
                .sortedByDescending { it.createdEpochMillis ?: 0L }
        }
        override fun restoreTable(backupName: String?): String? {
            val latest = listBackups(backupName).firstOrNull() ?: return null
            return restoreTableById(latest.id)
        }
        override fun restoreTableById(backupId: String): String? {
            val match = snapshots.firstOrNull { it.first.id == backupId } ?: return null
            rows.clear()
            rows.putAll(match.second)
            created = true
            return match.first.id
        }
        override fun cleanupTableBackups(backupName: String) {
            snapshots.removeAll { it.first.name == backupName }
        }

        override fun insertRecord(secret: Secret, memPassword: String, salt: String, timestamp: String) {
            rows[secret.domain to secret.access] = Secret(
                domain = secret.domain,
                access = secret.access,
                userId = CryptUtils.encrypt(secret.userId, memPassword, salt),
                password = CryptUtils.encrypt(secret.password, memPassword, salt),
                info = CryptUtils.encryptInfo(secret.info, memPassword, salt),
                timestamp = timestamp
            )
        }

        override fun insertEncryptedRecord(secret: Secret, timestamp: String) {
            rows[secret.domain to secret.access] = secret.copy(timestamp = timestamp)
        }

        override fun getRecord(domain: String, access: String): Secret? = rows[domain to access]

        override fun updateRecordInfoDictionary(
            domain: String,
            access: String,
            encryptedInfo: Map<String, String>,
            timestamp: String
        ) {
            val current = rows[domain to access] ?: return
            rows[domain to access] = current.copy(info = encryptedInfo, timestamp = timestamp)
        }

        override fun deleteRecord(domain: String, access: String) {
            rows.remove(domain to access)
        }

        override fun queryRecords(domain: String?): List<SecretKey> {
            return rows.keys
                .filter { domain == null || it.first == domain }
                .map { SecretKey(it.first, it.second) }
                .sorted()
        }
    }

    @Test
    fun fullCrudBackupAndReconfLifecycle() = runTest {
        val table = InMemorySecretTable()
        var config = WalletConfig(saltKey = CryptUtils.encryptKey("DevicePwd1!"))
        val repo = WalletRepository(
            tableProvider = { table },
            configProvider = { config }
        )

        val memPwd = "Memorable1!"
        val energySecret = Secret(
            domain = "energy",
            access = "smart energy",
            userId = "joe@email.com",
            password = "xy67Gh!8",
            info = mapOf("gas account" to "G15003798", "hotline" to "0800 123456")
        )

        repo.saveSecret(energySecret, memPwd)
        val loaded = repo.getSecret("energy", "smart energy", memPwd)
        assertNotNull(loaded)
        assertEquals("joe@email.com", loaded!!.userId)
        assertEquals("xy67Gh!8", loaded.password)
        assertEquals("G15003798", loaded.info["gas account"])

        // Delete a single info key without needing decryption
        repo.deleteInfoKey("energy", "smart energy", "hotline")
        val afterKeyDel = repo.getSecret("energy", "smart energy", memPwd)!!
        assertEquals(setOf("gas account"), afterKeyDel.info.keys)

        // Rename secret
        repo.renameSecret("energy", "smart energy", "utilities", "smart power")
        assertNull(repo.getSecret("energy", "smart energy", memPwd))
        assertEquals("joe@email.com", repo.getSecret("utilities", "smart power", memPwd)!!.userId)

        // Export encrypted JSON & import into fresh table
        val encJson = repo.exportJson(decrypt = false, memPassword = null)
        val dump = repo.dumpPlainText(memPwd)
        assertTrue(dump.contains("joe@email.com"))
        assertTrue(dump.contains("G15003798"))

        // Import into existing table skips duplicates
        val dupResult = repo.importJson(encJson, isDecrypted = false, memPassword = null)
        assertEquals(0, dupResult.importedCount)
        assertEquals(1, dupResult.skippedCount)

        // Reconfigure memorable password
        val newMemPwd = "NewMemPwd2!"
        val memReconf = repo.reconfMemorablePassword(memPwd, newMemPwd)
        assertEquals(1, memReconf.succeeded)
        assertTrue(memReconf.failed.isEmpty())
        assertEquals("xy67Gh!8", repo.getSecret("utilities", "smart power", newMemPwd)!!.password)

        // Reconfigure device password
        val devReconf = repo.reconfDevicePassword(
            memPassword = newMemPwd,
            newDevicePassword = "NewDevice2!",
            onNewSaltReady = { newSalt -> config = config.copy(saltKey = newSalt) }
        )
        assertEquals(1, devReconf.succeeded)
        assertTrue(devReconf.failed.isEmpty())
        assertEquals("xy67Gh!8", repo.getSecret("utilities", "smart power", newMemPwd)!!.password)
    }

    @Test
    fun tableBackupListAndRestoreWorkflow() = runTest {
        val table = InMemorySecretTable()
        val config = WalletConfig(saltKey = CryptUtils.encryptKey("DevicePwd1!"))
        val repo = WalletRepository(
            tableProvider = { table },
            configProvider = { config }
        )
        val memPwd = "Memorable1!"

        // Default backup name is "backup"
        repo.saveSecret(Secret("d1", "a1", "u1", "pwd_v1"), memPwd)
        val defaultId = repo.backupTable(null)
        assertNotNull(defaultId)
        assertEquals("backup", table.lastBackup)

        repo.saveSecret(Secret("d1", "a1", "u1", "pwd_v2"), memPwd)
        val nightlyId = repo.backupTable("nightly_eu")
        assertNotNull(nightlyId)

        // List all (newest first) and list filtered by prefix
        val all = repo.listBackups()
        assertEquals(listOf(nightlyId, defaultId), all.map { it.id })

        val filtered = repo.listBackups("night")
        assertEquals(listOf(nightlyId), filtered.map { it.id })
        assertTrue(repo.listBackups("missing").isEmpty())

        // Delete secret, then restore latest matching "night"
        repo.deleteSecret("d1", "a1")
        assertNull(repo.getSecret("d1", "a1", memPwd))
        assertEquals(nightlyId, repo.restoreTable("night"))
        assertEquals("pwd_v2", repo.getSecret("d1", "a1", memPwd)!!.password)

        // Restore specific earlier backup by id
        assertEquals(defaultId, repo.restoreTableById(defaultId!!))
        assertEquals("pwd_v1", repo.getSecret("d1", "a1", memPwd)!!.password)

        // Non-matching restore returns null
        assertNull(repo.restoreTable("does_not_exist"))
    }

    @Test
    fun configureDevicePasswordUpdatesSaltWithoutReencryptingSecrets() = runTest {
        val sharedTable = InMemorySecretTable()
        val initialSalt = CryptUtils.encryptKey("DevicePwd1!")
        var deviceAConfig = WalletConfig(saltKey = initialSalt)
        var deviceBConfig = WalletConfig(saltKey = initialSalt)

        val repoA = WalletRepository(
            tableProvider = { sharedTable },
            configProvider = { deviceAConfig }
        )
        val repoB = WalletRepository(
            tableProvider = { sharedTable },
            configProvider = { deviceBConfig }
        )

        val memPwd = "Memorable1!"
        val newDevicePwd = "NewDevice2!"

        repoA.saveSecret(
            Secret("cloud", "aws", "admin@example.com", "TopSecret#9", mapOf("region" to "eu-west-1")),
            memPwd
        )
        assertEquals("TopSecret#9", repoB.getSecret("cloud", "aws", memPwd)!!.password)

        // Device A rotates the device password and re-encrypts the shared table (reconf -d)
        val reconfResult = repoA.reconfDevicePassword(
            memPassword = memPwd,
            newDevicePassword = newDevicePwd,
            onNewSaltReady = { newSalt -> deviceAConfig = deviceAConfig.copy(saltKey = newSalt) }
        )
        assertEquals(1, reconfResult.succeeded)
        assertTrue(reconfResult.failed.isEmpty())

        // Device B still holds the old salt and cannot decrypt
        try {
            repoB.getSecret("cloud", "aws", memPwd)
            fail("Expected InvalidTokenException before updating device B's local device password")
        } catch (_: InvalidTokenException) {
            // expected
        }

        // Snapshot encrypted table state and backup count before conf -dp
        val rowsBefore = LinkedHashMap(sharedTable.rows)
        val backupsBefore = sharedTable.listBackups().size

        // Device B updates only its local device password without re-encrypting (conf -dp)
        val updatedSalt = repoB.configureDevicePassword(newDevicePwd) { newSalt ->
            deviceBConfig = deviceBConfig.copy(saltKey = newSalt)
        }

        // Table rows and backups are untouched
        assertEquals(rowsBefore, sharedTable.rows)
        assertEquals(backupsBefore, sharedTable.listBackups().size)

        // Salt matches new device password and Device B can now decrypt the already re-encrypted secret
        assertEquals(deviceAConfig.saltKey, updatedSalt)
        assertTrue(CryptUtils.verifyDevicePassword(newDevicePwd, deviceBConfig.saltKey))
        val decrypted = repoB.getSecret("cloud", "aws", memPwd)
        assertNotNull(decrypted)
        assertEquals("admin@example.com", decrypted!!.userId)
        assertEquals("TopSecret#9", decrypted.password)
        assertEquals("eu-west-1", decrypted.info["region"])
    }

    @Test
    fun configureDevicePasswordRejectsWeakPassword() = runTest {
        val table = InMemorySecretTable()
        val initialSalt = CryptUtils.encryptKey("DevicePwd1!")
        var config = WalletConfig(saltKey = initialSalt)
        val repo = WalletRepository(
            tableProvider = { table },
            configProvider = { config }
        )

        var callbackInvoked = false
        try {
            repo.configureDevicePassword("weak") { newSalt ->
                callbackInvoked = true
                config = config.copy(saltKey = newSalt)
            }
            fail("Expected IllegalArgumentException for weak device password")
        } catch (_: IllegalArgumentException) {
            // expected
        }

        assertFalse(callbackInvoked)
        assertEquals(initialSalt, config.saltKey)
    }
}
