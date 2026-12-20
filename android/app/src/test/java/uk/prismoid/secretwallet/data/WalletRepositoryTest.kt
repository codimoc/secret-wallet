package uk.prismoid.secretwallet.data

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uk.prismoid.secretwallet.crypto.CryptUtils
import uk.prismoid.secretwallet.model.Secret
import uk.prismoid.secretwallet.model.SecretKey
import uk.prismoid.secretwallet.model.WalletConfig
import uk.prismoid.secretwallet.storage.SecretTable

class WalletRepositoryTest {

    private class InMemorySecretTable : SecretTable {
        val rows = LinkedHashMap<Pair<String, String>, Secret>()
        var created = false
        var lastBackup: String? = null

        override fun hasTable(tableName: String?): Boolean = created
        override fun createTable(tableName: String?) { created = true }
        override fun dropTable() { rows.clear(); created = false }
        override fun backupTable(backupName: String): String { lastBackup = backupName; return backupName }
        override fun cleanupTableBackups(backupName: String) {}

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
}
