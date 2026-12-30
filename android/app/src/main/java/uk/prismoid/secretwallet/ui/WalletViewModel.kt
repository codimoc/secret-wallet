package uk.prismoid.secretwallet.ui

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uk.prismoid.secretwallet.crypto.CryptUtils
import uk.prismoid.secretwallet.crypto.InvalidTokenException
import uk.prismoid.secretwallet.data.ConfigStore
import uk.prismoid.secretwallet.data.WalletRepository
import uk.prismoid.secretwallet.model.Secret
import uk.prismoid.secretwallet.model.SecretKey
import uk.prismoid.secretwallet.model.StorageType
import uk.prismoid.secretwallet.model.TableBackup
import uk.prismoid.secretwallet.model.WalletConfig
import uk.prismoid.secretwallet.session.SessionManager
import uk.prismoid.secretwallet.storage.AwsDynamoTable
import uk.prismoid.secretwallet.storage.LocalSqliteTable
import uk.prismoid.secretwallet.storage.SecretTable
import java.nio.charset.StandardCharsets

data class PasswordPromptState(
    val title: String,
    val subtitle: String,
    val requireStrongConfirmation: Boolean,
    val error: String? = null
)

data class WalletUiState(
    val config: WalletConfig = WalletConfig(),
    val session: SessionManager.SessionState = SessionManager.SessionState(),
    val secrets: List<SecretKey> = emptyList(),
    val selectedSecret: Secret? = null,
    val detailError: String? = null,
    val isLoading: Boolean = false,
    val isRefreshing: Boolean = false,
    val statusMessage: String? = null,
    val errorMessage: String? = null,
    val passwordPrompt: PasswordPromptState? = null,
    val reconfProgress: WalletRepository.ReconfProgress? = null,
    val settingsUnlocked: Boolean = false,
    val settingsAuthLoading: Boolean = false,
    val settingsAuthError: String? = null,
    val tableBackups: List<TableBackup> = emptyList(),
    val isBackupsLoading: Boolean = false
)

class WalletViewModel(application: Application) : AndroidViewModel(application) {

    private val appContext = application.applicationContext
    private val configStore = ConfigStore(appContext)
    private val sessionManager = SessionManager()

    private val repository = WalletRepository(
        tableProvider = { cfg -> createTable(cfg) },
        configProvider = { configStore.getConfig() }
    )

    private val _uiState = MutableStateFlow(
        WalletUiState(
            config = configStore.getConfig(),
            session = sessionManager.state.value
        )
    )
    val uiState: StateFlow<WalletUiState> = _uiState.asStateFlow()

    private var pendingPasswordAction: ((String) -> Unit)? = null

    init {
        sessionManager.setTimeoutSeconds(configStore.getConfig().sessionTimeoutSeconds)

        viewModelScope.launch {
            configStore.config.collect { cfg ->
                sessionManager.setTimeoutSeconds(cfg.sessionTimeoutSeconds)
                _uiState.update { it.copy(config = cfg) }
            }
        }

        viewModelScope.launch {
            sessionManager.state.collect { sess ->
                _uiState.update { state ->
                    state.copy(
                        session = sess,
                        selectedSecret = if (!sess.isUnlocked) null else state.selectedSecret
                    )
                }
            }
        }

        // Keep countdown badge live and eagerly clear expired passwords from memory.
        viewModelScope.launch {
            while (isActive) {
                if (sessionManager.state.value.isUnlocked) {
                    sessionManager.tick()
                }
                delay(1_000L)
            }
        }

        if (configStore.getConfig().isConfigured) {
            refreshSecrets()
        }
    }

    private fun createTable(cfg: WalletConfig): SecretTable {
        return when (cfg.storageType) {
            StorageType.LOCAL_SQLITE -> LocalSqliteTable(appContext, cfg.tableName)
            StorageType.AWS_DYNAMO -> AwsDynamoTable(cfg.tableName, cfg.awsCredentials)
        }
    }

    fun clearMessages() {
        _uiState.update { it.copy(statusMessage = null, errorMessage = null) }
    }

    fun lockWallet() {
        sessionManager.lock()
        _uiState.update {
            it.copy(
                selectedSecret = null,
                settingsUnlocked = false,
                settingsAuthError = null,
                statusMessage = "Wallet locked"
            )
        }
    }

    fun lockSettings() {
        _uiState.update {
            it.copy(
                settingsUnlocked = false,
                settingsAuthLoading = false,
                settingsAuthError = null
            )
        }
    }

    fun clearSettingsAuthError() {
        _uiState.update { it.copy(settingsAuthError = null) }
    }

    fun unlockSettingsWithDevicePassword(devicePassword: String) {
        val expectedSalt = configStore.getConfig().saltKey
        if (expectedSalt.isBlank()) {
            _uiState.update { it.copy(settingsUnlocked = true, settingsAuthError = null) }
            return
        }
        if (devicePassword.isEmpty()) {
            _uiState.update { it.copy(settingsAuthError = "Enter your device password.") }
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(settingsAuthLoading = true, settingsAuthError = null) }
            val valid = withContext(Dispatchers.Default) {
                CryptUtils.verifyDevicePassword(devicePassword, expectedSalt)
            }
            if (valid) {
                _uiState.update {
                    it.copy(
                        settingsUnlocked = true,
                        settingsAuthLoading = false,
                        settingsAuthError = null
                    )
                }
            } else {
                _uiState.update {
                    it.copy(
                        settingsUnlocked = false,
                        settingsAuthLoading = false,
                        settingsAuthError = "Incorrect device password."
                    )
                }
            }
        }
    }

    fun onAppBackgrounded() {
        if (configStore.getConfig().lockOnBackground) {
            if (sessionManager.state.value.isUnlocked) {
                sessionManager.lock()
            }
            _uiState.update {
                it.copy(
                    selectedSecret = null,
                    settingsUnlocked = false,
                    settingsAuthLoading = false,
                    settingsAuthError = null
                )
            }
        }
    }

    fun promptUnlockOnly() {
        requestMemorablePassword(
            title = "Unlock Wallet",
            subtitle = "Enter your memorable password to unlock the session.",
            requireStrongConfirmation = false
        ) {
            _uiState.update { it.copy(statusMessage = "Wallet unlocked") }
        }
    }

    private fun requestMemorablePassword(
        title: String,
        subtitle: String,
        requireStrongConfirmation: Boolean,
        onPasswordReady: (String) -> Unit
    ) {
        val existing = sessionManager.getPassword()
        if (existing != null) {
            onPasswordReady(existing)
            return
        }
        pendingPasswordAction = onPasswordReady
        _uiState.update {
            it.copy(
                passwordPrompt = PasswordPromptState(
                    title = title,
                    subtitle = subtitle,
                    requireStrongConfirmation = requireStrongConfirmation
                )
            )
        }
    }

    fun submitMemorablePassword(password: String) {
        val action = pendingPasswordAction
        pendingPasswordAction = null
        sessionManager.unlock(password)
        _uiState.update { it.copy(passwordPrompt = null) }
        action?.invoke(password)
    }

    fun dismissPasswordPrompt() {
        pendingPasswordAction = null
        _uiState.update { it.copy(passwordPrompt = null) }
    }

    fun completeInitialSetup(
        config: WalletConfig,
        devicePassword: String?,
        existingSaltKey: String? = null,
        onSuccess: () -> Unit
    ) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            try {
                val saltKey = when {
                    !existingSaltKey.isNullOrBlank() -> existingSaltKey
                    !devicePassword.isNullOrBlank() -> withContext(Dispatchers.Default) {
                        CryptUtils.encryptKey(devicePassword)
                    }
                    else -> throw IllegalArgumentException("A device configuration password is required")
                }
                val finalConfig = config.copy(saltKey = saltKey)
                repository.createTableForConfig(finalConfig)
                configStore.saveConfig(finalConfig)
                val list = repository.listSecrets(null)
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        secrets = list,
                        statusMessage = "Secret Wallet configured"
                    )
                }
                onSuccess()
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = e.message ?: "Configuration failed"
                    )
                }
            }
        }
    }

    fun importConfigFromUri(uri: Uri, onImported: (WalletConfig) -> Unit) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            try {
                val text = readTextFromUri(uri)
                val imported = configStore.importPythonConfigJson(text)
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        statusMessage = "Imported configuration from secretwallet.json"
                    )
                }
                onImported(imported)
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = "Failed to import config: ${e.message}"
                    )
                }
            }
        }
    }

    fun exportConfigToUri(uri: Uri) {
        viewModelScope.launch {
            try {
                val json = configStore.exportPythonConfigJson()
                writeTextToUri(uri, json)
                _uiState.update { it.copy(statusMessage = "Exported secretwallet.json") }
            } catch (e: Exception) {
                _uiState.update { it.copy(errorMessage = "Export failed: ${e.message}") }
            }
        }
    }

    fun testAwsConnection(config: WalletConfig, onResult: (Boolean, String) -> Unit) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            try {
                val exists = repository.testConnection(config)
                _uiState.update { it.copy(isLoading = false) }
                if (exists) {
                    onResult(true, "Connected! Table '${config.tableName}' exists.")
                } else {
                    onResult(true, "Connected! Table '${config.tableName}' will be created on save.")
                }
            } catch (e: Exception) {
                _uiState.update { it.copy(isLoading = false) }
                onResult(false, e.message ?: "Connection failed")
            }
        }
    }

    fun refreshSecrets(isPullRefresh: Boolean = false) {
        if (!configStore.getConfig().isConfigured) return
        viewModelScope.launch {
            _uiState.update {
                if (isPullRefresh) it.copy(isRefreshing = true, errorMessage = null)
                else it.copy(isLoading = true, errorMessage = null)
            }
            try {
                val list = repository.listSecrets(null)
                _uiState.update {
                    it.copy(secrets = list, isLoading = false, isRefreshing = false)
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        isRefreshing = false,
                        errorMessage = e.message ?: "Failed to load secrets"
                    )
                }
            }
        }
    }

    fun clearSelectedSecret() {
        _uiState.update { it.copy(selectedSecret = null, detailError = null) }
    }

    fun openSecret(domain: String, access: String) {
        _uiState.update { it.copy(selectedSecret = null, detailError = null) }
        requestMemorablePassword(
            title = "Decrypt Secret",
            subtitle = "Enter your memorable password to view $domain / $access.",
            requireStrongConfirmation = false
        ) { memPwd ->
            viewModelScope.launch {
                _uiState.update { it.copy(isLoading = true, detailError = null) }
                try {
                    val secret = repository.getSecret(domain, access, memPwd)
                    if (secret == null) {
                        _uiState.update {
                            it.copy(isLoading = false, detailError = "Secret not found.")
                        }
                    } else {
                        _uiState.update {
                            it.copy(isLoading = false, selectedSecret = secret, detailError = null)
                        }
                    }
                } catch (e: InvalidTokenException) {
                    sessionManager.lock()
                    _uiState.update {
                        it.copy(
                            isLoading = false,
                            detailError = "InvalidToken: Incorrect memorable password or mismatched device configuration key."
                        )
                    }
                } catch (e: Exception) {
                    _uiState.update {
                        it.copy(
                            isLoading = false,
                            detailError = e.message ?: "Failed to decrypt secret"
                        )
                    }
                }
            }
        }
    }

    fun saveSecret(secret: Secret, isNew: Boolean, onSaved: () -> Unit) {
        requestMemorablePassword(
            title = if (isNew) "Encrypt New Secret" else "Encrypt Secret Changes",
            subtitle = "Enter your memorable password to encrypt ${secret.domain} / ${secret.access}.",
            requireStrongConfirmation = isNew && _uiState.value.secrets.isEmpty()
        ) { memPwd ->
            viewModelScope.launch {
                _uiState.update { it.copy(isLoading = true, errorMessage = null) }
                try {
                    repository.saveSecret(secret, memPwd)
                    val refreshedList = repository.listSecrets(null)
                    val reloaded = repository.getSecret(secret.domain, secret.access, memPwd)
                    _uiState.update {
                        it.copy(
                            isLoading = false,
                            secrets = refreshedList,
                            selectedSecret = reloaded,
                            statusMessage = "Secret saved"
                        )
                    }
                    onSaved()
                } catch (e: Exception) {
                    _uiState.update {
                        it.copy(
                            isLoading = false,
                            errorMessage = e.message ?: "Failed to save secret"
                        )
                    }
                }
            }
        }
    }

    fun renameSecret(
        domain: String,
        access: String,
        newDomain: String,
        newAccess: String,
        onRenamed: (String, String) -> Unit = { _, _ -> }
    ) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            try {
                repository.renameSecret(domain, access, newDomain, newAccess)
                val list = repository.listSecrets(null)
                val updatedSelected = _uiState.value.selectedSecret?.let { sel ->
                    if (sel.domain == domain && sel.access == access) {
                        sel.copy(domain = newDomain, access = newAccess)
                    } else sel
                }
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        secrets = list,
                        selectedSecret = updatedSelected,
                        statusMessage = "Renamed to $newDomain / $newAccess"
                    )
                }
                onRenamed(newDomain, newAccess)
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(isLoading = false, errorMessage = e.message ?: "Rename failed")
                }
            }
        }
    }

    fun deleteSecret(domain: String, access: String, onDeleted: () -> Unit = {}) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            try {
                repository.deleteSecret(domain, access)
                val list = repository.listSecrets(null)
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        secrets = list,
                        selectedSecret = null,
                        statusMessage = "Deleted $domain / $access"
                    )
                }
                onDeleted()
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(isLoading = false, errorMessage = e.message ?: "Delete failed")
                }
            }
        }
    }

    fun deleteDomain(domain: String) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            try {
                repository.deleteDomain(domain)
                val list = repository.listSecrets(null)
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        secrets = list,
                        statusMessage = "Deleted all secrets in '$domain'"
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(isLoading = false, errorMessage = e.message ?: "Delete domain failed")
                }
            }
        }
    }

    fun deleteInfoKey(domain: String, access: String, infoKey: String) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            try {
                repository.deleteInfoKey(domain, access, infoKey)
                val updated = _uiState.value.selectedSecret?.let { sel ->
                    sel.copy(info = sel.info.toMutableMap().apply { remove(infoKey) })
                }
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        selectedSecret = updated,
                        statusMessage = "Removed field '$infoKey'"
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(isLoading = false, errorMessage = e.message ?: "Failed to remove field")
                }
            }
        }
    }

    fun exportBackupJson(uri: Uri, decrypt: Boolean) {
        if (decrypt) {
            requestMemorablePassword(
                title = "Export Decrypted JSON",
                subtitle = "Enter your memorable password to decrypt all secrets for export.",
                requireStrongConfirmation = false
            ) { memPwd ->
                performExportJson(uri, decrypt = true, memPassword = memPwd)
            }
        } else {
            performExportJson(uri, decrypt = false, memPassword = null)
        }
    }

    private fun performExportJson(uri: Uri, decrypt: Boolean, memPassword: String?) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            try {
                val json = repository.exportJson(decrypt = decrypt, memPassword = memPassword)
                writeTextToUri(uri, json)
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        statusMessage = if (decrypt) "Exported decrypted JSON backup" else "Exported encrypted JSON backup"
                    )
                }
            } catch (e: InvalidTokenException) {
                sessionManager.lock()
                _uiState.update {
                    it.copy(isLoading = false, errorMessage = "InvalidToken: Incorrect memorable password.")
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(isLoading = false, errorMessage = e.message ?: "Export failed")
                }
            }
        }
    }

    fun exportPlainTextDump(uri: Uri) {
        requestMemorablePassword(
            title = "Dump Plaintext Wallet",
            subtitle = "Enter your memorable password to dump all secrets to text.",
            requireStrongConfirmation = false
        ) { memPwd ->
            viewModelScope.launch {
                _uiState.update { it.copy(isLoading = true, errorMessage = null) }
                try {
                    val dump = repository.dumpPlainText(memPwd)
                    writeTextToUri(uri, dump)
                    _uiState.update {
                        it.copy(isLoading = false, statusMessage = "Exported plaintext dump")
                    }
                } catch (e: InvalidTokenException) {
                    sessionManager.lock()
                    _uiState.update {
                        it.copy(isLoading = false, errorMessage = "InvalidToken: Incorrect memorable password.")
                    }
                } catch (e: Exception) {
                    _uiState.update {
                        it.copy(isLoading = false, errorMessage = e.message ?: "Dump failed")
                    }
                }
            }
        }
    }

    fun importBackupJson(uri: Uri, isDecrypted: Boolean) {
        if (isDecrypted) {
            requestMemorablePassword(
                title = "Import Decrypted JSON",
                subtitle = "Enter your memorable password to encrypt imported secrets.",
                requireStrongConfirmation = true
            ) { memPwd ->
                performImportJson(uri, isDecrypted = true, memPassword = memPwd)
            }
        } else {
            performImportJson(uri, isDecrypted = false, memPassword = null)
        }
    }

    private fun performImportJson(uri: Uri, isDecrypted: Boolean, memPassword: String?) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            try {
                val jsonText = readTextFromUri(uri)
                val result = repository.importJson(jsonText, isDecrypted, memPassword)
                val list = repository.listSecrets(null)
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        secrets = list,
                        statusMessage = "Imported ${result.importedCount} secrets (${result.skippedCount} existing skipped)"
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(isLoading = false, errorMessage = "Import failed: ${e.message}")
                }
            }
        }
    }

    fun loadTableBackups(nameFilter: String? = null) {
        if (!configStore.getConfig().isConfigured) return
        viewModelScope.launch {
            _uiState.update { it.copy(isBackupsLoading = true, errorMessage = null) }
            try {
                val backups = repository.listBackups(nameFilter)
                _uiState.update {
                    it.copy(tableBackups = backups, isBackupsLoading = false)
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isBackupsLoading = false,
                        errorMessage = "Failed to list backups: ${e.message}"
                    )
                }
            }
        }
    }

    fun createTableBackup(backupName: String? = null, activeFilter: String? = null) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            try {
                val backupId = repository.backupTable(backupName)
                val refreshedBackups = runCatching { repository.listBackups(activeFilter) }
                    .getOrDefault(_uiState.value.tableBackups)
                val label = backupName?.trim().takeUnless { it.isNullOrEmpty() } ?: "backup"
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        tableBackups = refreshedBackups,
                        statusMessage = if (backupId != null) {
                            "Table backup '$label' created"
                        } else {
                            "Table backup created"
                        }
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = "Backup failed: ${e.message}"
                    )
                }
            }
        }
    }

    fun restoreLatestTableBackup(nameFilter: String? = null) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            try {
                val restoredId = repository.restoreTable(nameFilter)
                if (restoredId == null) {
                    _uiState.update {
                        it.copy(
                            isLoading = false,
                            errorMessage = "No matching backup found to restore"
                        )
                    }
                    return@launch
                }
                val refreshedSecrets = repository.listSecrets(null)
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        secrets = refreshedSecrets,
                        selectedSecret = null,
                        statusMessage = "Table restored from latest matching backup"
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = "Restore failed: ${e.message}"
                    )
                }
            }
        }
    }

    fun restoreTableBackup(backup: TableBackup) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            try {
                val restoredId = repository.restoreTableById(backup.id)
                if (restoredId == null) {
                    _uiState.update {
                        it.copy(
                            isLoading = false,
                            errorMessage = "Backup '${backup.name}' could not be found"
                        )
                    }
                    return@launch
                }
                val refreshedSecrets = repository.listSecrets(null)
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        secrets = refreshedSecrets,
                        selectedSecret = null,
                        statusMessage = "Table restored from '${backup.name}'"
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = "Restore failed: ${e.message}"
                    )
                }
            }
        }
    }

    fun updateSettings(newConfig: WalletConfig) {
        viewModelScope.launch {
            val storageChanged = newConfig.storageType != configStore.getConfig().storageType ||
                newConfig.tableName != configStore.getConfig().tableName ||
                newConfig.awsCredentials != configStore.getConfig().awsCredentials
            configStore.saveConfig(newConfig)
            _uiState.update {
                it.copy(
                    statusMessage = "Settings saved",
                    tableBackups = if (storageChanged) emptyList() else it.tableBackups
                )
            }
            if (storageChanged) {
                refreshSecrets()
            }
        }
    }

    fun reconfigureMemorablePassword(oldMem: String, newMem: String, onFinished: () -> Unit) {
        sessionManager.lock()
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            try {
                val result = repository.reconfMemorablePassword(oldMem, newMem) { progress ->
                    _uiState.update { it.copy(reconfProgress = progress) }
                }
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        reconfProgress = null,
                        statusMessage = if (result.failed.isEmpty()) {
                            "Re-encrypted ${result.succeeded} secrets with new memorable password."
                        } else {
                            "Re-encrypted ${result.succeeded} secrets; ${result.failed.size} failed."
                        },
                        errorMessage = if (result.failed.isNotEmpty()) result.failed.joinToString("\n") else null
                    )
                }
                onFinished()
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        reconfProgress = null,
                        errorMessage = e.message ?: "Reconfiguration failed"
                    )
                }
            }
        }
    }

    fun reconfigureDevicePassword(memPassword: String, newDevicePassword: String, onFinished: () -> Unit) {
        sessionManager.lock()
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            try {
                val result = repository.reconfDevicePassword(
                    memPassword = memPassword,
                    newDevicePassword = newDevicePassword,
                    onNewSaltReady = { newSalt -> configStore.updateSaltKey(newSalt) },
                    onProgress = { progress -> _uiState.update { it.copy(reconfProgress = progress) } }
                )
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        reconfProgress = null,
                        statusMessage = if (result.failed.isEmpty()) {
                            "Re-encrypted ${result.succeeded} secrets with new device key."
                        } else {
                            "Re-encrypted ${result.succeeded} secrets; ${result.failed.size} failed."
                        },
                        errorMessage = if (result.failed.isNotEmpty()) result.failed.joinToString("\n") else null
                    )
                }
                onFinished()
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        reconfProgress = null,
                        errorMessage = e.message ?: "Device reconfiguration failed"
                    )
                }
            }
        }
    }

    /**
     * Updates only the local device encryption key without re-encrypting any secrets
     * in the table (mirrors `secret_wallet conf -dp`).
     */
    fun configureDevicePassword(newDevicePassword: String, onFinished: () -> Unit = {}) {
        sessionManager.lock()
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isLoading = true,
                    errorMessage = null,
                    selectedSecret = null
                )
            }
            try {
                repository.configureDevicePassword(
                    newDevicePassword = newDevicePassword,
                    onNewSaltReady = { newSalt -> configStore.updateSaltKey(newSalt) }
                )
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        statusMessage = "Device password updated without re-encrypting secrets."
                    )
                }
                onFinished()
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = e.message ?: "Failed to update device password"
                    )
                }
            }
        }
    }

    private suspend fun readTextFromUri(uri: Uri): String = withContext(Dispatchers.IO) {
        appContext.contentResolver.openInputStream(uri)?.use { input ->
            input.bufferedReader(StandardCharsets.UTF_8).readText()
        } ?: throw IllegalStateException("Could not open file for reading")
    }

    private suspend fun writeTextToUri(uri: Uri, text: String) = withContext(Dispatchers.IO) {
        appContext.contentResolver.openOutputStream(uri)?.use { output ->
            output.write(text.toByteArray(StandardCharsets.UTF_8))
        } ?: throw IllegalStateException("Could not open file for writing")
    }
}
