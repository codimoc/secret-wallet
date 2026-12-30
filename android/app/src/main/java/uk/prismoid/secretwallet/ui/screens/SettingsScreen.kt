package uk.prismoid.secretwallet.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Cloud
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MenuAnchorType
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import uk.prismoid.secretwallet.BuildConfig
import uk.prismoid.secretwallet.model.AwsCredentials
import uk.prismoid.secretwallet.model.StorageType
import uk.prismoid.secretwallet.model.WalletConfig
import uk.prismoid.secretwallet.model.WalletConstants
import uk.prismoid.secretwallet.ui.WalletUiState
import uk.prismoid.secretwallet.ui.components.ConfigureDevicePasswordDialog
import uk.prismoid.secretwallet.ui.components.PasswordTextField
import uk.prismoid.secretwallet.ui.components.ReconfPasswordDialog

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    uiState: WalletUiState,
    onUnlockWithDevicePassword: (String) -> Unit,
    onClearUnlockError: () -> Unit,
    onSaveConfig: (WalletConfig) -> Unit,
    onTestAws: (WalletConfig, (Boolean, String) -> Unit) -> Unit,
    onReconfMemorable: (oldMem: String, newMem: String) -> Unit,
    onReconfDevice: (memPwd: String, newDevicePwd: String) -> Unit,
    onConfigureDevicePassword: (newDevicePwd: String) -> Unit,
    onBack: () -> Unit
) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Settings") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                }
            )
        }
    ) { padding ->
        val contentModifier = Modifier
            .fillMaxSize()
            .padding(padding)
            .consumeWindowInsets(padding)
            .imePadding()

        if (uiState.config.isConfigured && !uiState.settingsUnlocked) {
            SettingsLockedContent(
                isVerifying = uiState.settingsAuthLoading,
                errorMessage = uiState.settingsAuthError,
                onUnlock = onUnlockWithDevicePassword,
                onPasswordChanged = onClearUnlockError,
                modifier = contentModifier
            )
        } else {
            SettingsUnlockedContent(
                uiState = uiState,
                onSaveConfig = onSaveConfig,
                onTestAws = onTestAws,
                onReconfMemorable = onReconfMemorable,
                onReconfDevice = onReconfDevice,
                onConfigureDevicePassword = onConfigureDevicePassword,
                modifier = contentModifier
            )
        }
    }
}

@Composable
private fun SettingsLockedContent(
    isVerifying: Boolean,
    errorMessage: String?,
    onUnlock: (String) -> Unit,
    onPasswordChanged: () -> Unit,
    modifier: Modifier = Modifier
) {
    var devicePassword by remember { mutableStateOf("") }

    Column(
        modifier = modifier
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Icon(
                    imageVector = Icons.Default.Lock,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(40.dp)
                )
                Text(
                    text = "Device Password Required",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = "Enter your device configuration password to view or edit settings, AWS IAM keys, and AWS region.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                PasswordTextField(
                    value = devicePassword,
                    onValueChange = {
                        devicePassword = it
                        if (errorMessage != null) onPasswordChanged()
                    },
                    label = "Device configuration password",
                    isError = errorMessage != null,
                    supportingText = errorMessage
                )
                Button(
                    onClick = { onUnlock(devicePassword) },
                    enabled = !isVerifying && devicePassword.isNotEmpty(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) {
                    if (isVerifying) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(20.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary
                        )
                    } else {
                        Text("Unlock Settings")
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SettingsUnlockedContent(
    uiState: WalletUiState,
    onSaveConfig: (WalletConfig) -> Unit,
    onTestAws: (WalletConfig, (Boolean, String) -> Unit) -> Unit,
    onReconfMemorable: (oldMem: String, newMem: String) -> Unit,
    onReconfDevice: (memPwd: String, newDevicePwd: String) -> Unit,
    onConfigureDevicePassword: (newDevicePwd: String) -> Unit,
    modifier: Modifier = Modifier
) {
    val cfg = uiState.config
    var storageType by remember(cfg) { mutableStateOf(cfg.storageType) }
    var tableName by remember(cfg) { mutableStateOf(cfg.tableName) }
    var accessKeyId by remember(cfg) { mutableStateOf(cfg.awsCredentials.accessKeyId) }
    var secretAccessKey by remember(cfg) { mutableStateOf(cfg.awsCredentials.secretAccessKey) }
    var region by remember(cfg) { mutableStateOf(cfg.awsCredentials.region) }
    var regionExpanded by remember { mutableStateOf(false) }

    var timeoutText by remember(cfg) { mutableStateOf(cfg.sessionTimeoutSeconds.toString()) }
    var protectScreen by remember(cfg) { mutableStateOf(cfg.protectScreen) }
    var lockOnBackground by remember(cfg) { mutableStateOf(cfg.lockOnBackground) }

    var awsTestResult by remember { mutableStateOf<Pair<Boolean, String>?>(null) }
    var showReconfMemDialog by remember { mutableStateOf(false) }
    var showReconfDeviceDialog by remember { mutableStateOf(false) }
    var showConfDeviceDialog by remember { mutableStateOf(false) }

    fun buildConfig(): WalletConfig {
        val parsedTimeout = timeoutText.toIntOrNull()?.coerceIn(10, 3600) ?: WalletConstants.DEFAULT_SESSION_TIMEOUT
        return cfg.copy(
            storageType = storageType,
            tableName = tableName.trim().ifBlank { WalletConstants.DEFAULT_TABLE_NAME },
            awsCredentials = AwsCredentials(
                accessKeyId = accessKeyId.trim(),
                secretAccessKey = secretAccessKey.trim(),
                region = region.trim()
            ),
            sessionTimeoutSeconds = parsedTimeout,
            protectScreen = protectScreen,
            lockOnBackground = lockOnBackground
        )
    }

    Column(
        modifier = modifier
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
            // Storage settings
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Storage Backend",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        FilterChip(
                            selected = storageType == StorageType.LOCAL_SQLITE,
                            onClick = { storageType = StorageType.LOCAL_SQLITE },
                            label = { Text("Local SQLite") },
                            leadingIcon = { Icon(Icons.Default.PhoneAndroid, null, Modifier.size(18.dp)) },
                            modifier = Modifier.weight(1f)
                        )
                        FilterChip(
                            selected = storageType == StorageType.AWS_DYNAMO,
                            onClick = { storageType = StorageType.AWS_DYNAMO },
                            label = { Text("AWS DynamoDB") },
                            leadingIcon = { Icon(Icons.Default.Cloud, null, Modifier.size(18.dp)) },
                            modifier = Modifier.weight(1f)
                        )
                    }
                    OutlinedTextField(
                        value = tableName,
                        onValueChange = { tableName = it },
                        label = { Text("Table name") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    if (storageType == StorageType.AWS_DYNAMO) {
                        OutlinedTextField(
                            value = accessKeyId,
                            onValueChange = { accessKeyId = it; awsTestResult = null },
                            label = { Text("AWS Access Key ID") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        PasswordTextField(
                            value = secretAccessKey,
                            onValueChange = { secretAccessKey = it; awsTestResult = null },
                            label = "AWS Secret Access Key"
                        )
                        ExposedDropdownMenuBox(
                            expanded = regionExpanded,
                            onExpandedChange = { regionExpanded = it }
                        ) {
                            OutlinedTextField(
                                value = region,
                                onValueChange = { region = it; awsTestResult = null },
                                label = { Text("AWS Region") },
                                singleLine = true,
                                trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(regionExpanded) },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .menuAnchor(MenuAnchorType.PrimaryEditable)
                            )
                            ExposedDropdownMenu(
                                expanded = regionExpanded,
                                onDismissRequest = { regionExpanded = false }
                            ) {
                                WalletConstants.COMMON_AWS_REGIONS.forEach { preset ->
                                    DropdownMenuItem(
                                        text = { Text(preset) },
                                        onClick = { region = preset; regionExpanded = false }
                                    )
                                }
                            }
                        }
                        OutlinedButton(
                            onClick = {
                                val candidate = buildConfig()
                                onTestAws(candidate) { ok, msg -> awsTestResult = ok to msg }
                            },
                            enabled = !uiState.isLoading,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Test AWS Connection")
                        }
                        awsTestResult?.let { (ok, msg) ->
                            Text(
                                text = msg,
                                style = MaterialTheme.typography.bodySmall,
                                color = if (ok) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.error
                            )
                        }
                    }
                }
            }

            // Session & security settings
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Session & Security",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    OutlinedTextField(
                        value = timeoutText,
                        onValueChange = { timeoutText = it.filter { ch -> ch.isDigit() } },
                        label = { Text("Session password timeout (seconds)") },
                        supportingText = { Text("Default: 60s. Memorable password is kept in RAM only.") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Block screenshots & recents preview", style = MaterialTheme.typography.bodyMedium)
                            Text(
                                "Sets Android FLAG_SECURE on app window",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(checked = protectScreen, onCheckedChange = { protectScreen = it })
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Lock wallet when app goes to background", style = MaterialTheme.typography.bodyMedium)
                            Text(
                                "Immediately clears memorable password from memory",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(checked = lockOnBackground, onCheckedChange = { lockOnBackground = it })
                    }
                }
            }

            Button(
                onClick = { onSaveConfig(buildConfig()) },
                enabled = !uiState.isLoading,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
            ) {
                Text("Save Settings")
            }

            // Reconfiguration section (reconf -m / reconf -d)
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Reconfigure Encryption Keys",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Matches 'secret_wallet reconf -m' and 'reconf -d'. Backs up the table and re-encrypts every secret.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedButton(
                        onClick = { showReconfMemDialog = true },
                        enabled = !uiState.isLoading,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Change Memorable Password")
                    }
                    OutlinedButton(
                        onClick = { showReconfDeviceDialog = true },
                        enabled = !uiState.isLoading,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Change Device Password")
                    }
                }
            }

            // Device password configuration without re-encryption (conf -dp)
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Configure Device Password (No Re-encryption)",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Matches 'secret_wallet conf -dp'. Updates only this device's local encryption key without re-encrypting secrets. Use this after another device sharing the same table has already re-encrypted it.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedButton(
                        onClick = { showConfDeviceDialog = true },
                        enabled = !uiState.isLoading,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(
                            imageVector = Icons.Default.Warning,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.error,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.size(8.dp))
                        Text("Set Device Password Without Re-encrypting")
                    }
                }
            }

            Text(
                text = "Secret Wallet Android v${BuildConfig.VERSION_NAME} • Compatible with secret-wallet-codimoc CLI",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Spacer(Modifier.height(16.dp))
    }

    if (showReconfMemDialog) {
        ReconfPasswordDialog(
            isDevicePassword = false,
            onConfirm = { oldMem, newMem ->
                showReconfMemDialog = false
                onReconfMemorable(oldMem, newMem)
            },
            onDismiss = { showReconfMemDialog = false }
        )
    }

    if (showReconfDeviceDialog) {
        ReconfPasswordDialog(
            isDevicePassword = true,
            onConfirm = { memPwd, newDevicePwd ->
                showReconfDeviceDialog = false
                onReconfDevice(memPwd, newDevicePwd)
            },
            onDismiss = { showReconfDeviceDialog = false }
        )
    }

    if (showConfDeviceDialog) {
        ConfigureDevicePasswordDialog(
            onConfirm = { newDevicePwd ->
                showConfDeviceDialog = false
                onConfigureDevicePassword(newDevicePwd)
            },
            onDismiss = { showConfDeviceDialog = false }
        )
    }

    uiState.reconfProgress?.let { progress ->
        AlertDialog(
            onDismissRequest = {},
            title = { Text("Re-encrypting Wallet...") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Processing ${progress.current} of ${progress.total}:")
                    Text(
                        "${progress.domain} / ${progress.access}",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.Medium
                    )
                    LinearProgressIndicator(
                        progress = {
                            if (progress.total > 0) progress.current.toFloat() / progress.total.toFloat()
                            else 0f
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {}
        )
    }
}
