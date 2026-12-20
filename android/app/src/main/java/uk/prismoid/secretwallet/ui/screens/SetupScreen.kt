package uk.prismoid.secretwallet.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Cloud
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MenuAnchorType
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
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
import androidx.compose.ui.unit.dp
import uk.prismoid.secretwallet.crypto.PasswordPolicy
import uk.prismoid.secretwallet.model.AwsCredentials
import uk.prismoid.secretwallet.model.StorageType
import uk.prismoid.secretwallet.model.WalletConfig
import uk.prismoid.secretwallet.model.WalletConstants
import uk.prismoid.secretwallet.ui.WalletUiState
import uk.prismoid.secretwallet.ui.components.PasswordStrengthChecklist
import uk.prismoid.secretwallet.ui.components.PasswordTextField

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SetupScreen(
    uiState: WalletUiState,
    onTestAws: (WalletConfig, (Boolean, String) -> Unit) -> Unit,
    onImportConfigUri: (android.net.Uri, (WalletConfig) -> Unit) -> Unit,
    onCompleteSetup: (WalletConfig, devicePassword: String?, importedSaltKey: String?) -> Unit
) {
    var storageType by remember { mutableStateOf(uiState.config.storageType) }
    var tableName by remember { mutableStateOf(uiState.config.tableName) }
    var accessKeyId by remember { mutableStateOf(uiState.config.awsCredentials.accessKeyId) }
    var secretAccessKey by remember { mutableStateOf(uiState.config.awsCredentials.secretAccessKey) }
    var region by remember { mutableStateOf(uiState.config.awsCredentials.region) }
    var regionDropdownExpanded by remember { mutableStateOf(false) }

    var devicePassword by remember { mutableStateOf("") }
    var confirmDevicePassword by remember { mutableStateOf("") }
    var importedSaltKey by remember { mutableStateOf<String?>(null) }

    var localError by remember { mutableStateOf<String?>(null) }
    var awsTestResult by remember { mutableStateOf<Pair<Boolean, String>?>(null) }

    val importConfigLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            onImportConfigUri(uri) { imported ->
                importedSaltKey = imported.saltKey
                storageType = imported.storageType
                tableName = imported.tableName
                localError = null
            }
        }
    }

    fun buildCandidateConfig(): WalletConfig = uiState.config.copy(
        storageType = storageType,
        tableName = tableName.trim().ifBlank { WalletConstants.DEFAULT_TABLE_NAME },
        awsCredentials = AwsCredentials(
            accessKeyId = accessKeyId.trim(),
            secretAccessKey = secretAccessKey.trim(),
            region = region.trim()
        )
    )

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Secret Wallet Setup") }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .consumeWindowInsets(padding)
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)
            ) {
                Row(
                    modifier = Modifier.padding(16.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = Icons.Default.Lock,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onPrimaryContainer,
                        modifier = Modifier.size(32.dp)
                    )
                    Column {
                        Text(
                            text = "Welcome to Secret Wallet",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onPrimaryContainer
                        )
                        Text(
                            text = "Configure your storage backend and device encryption key. Compatible with the desktop Python CLI.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onPrimaryContainer
                        )
                    }
                }
            }

            // Step 1: Storage Type
            Text(
                text = "1. Choose Storage Backend",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                FilterChip(
                    selected = storageType == StorageType.LOCAL_SQLITE,
                    onClick = { storageType = StorageType.LOCAL_SQLITE; awsTestResult = null },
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

            // Step 1b: AWS Credentials (if DynamoDB)
            if (storageType == StorageType.AWS_DYNAMO) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Text(
                            text = "AWS DynamoDB Credentials",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold
                        )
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
                            expanded = regionDropdownExpanded,
                            onExpandedChange = { regionDropdownExpanded = it }
                        ) {
                            OutlinedTextField(
                                value = region,
                                onValueChange = { region = it; awsTestResult = null },
                                label = { Text("AWS Region") },
                                singleLine = true,
                                trailingIcon = {
                                    ExposedDropdownMenuDefaults.TrailingIcon(expanded = regionDropdownExpanded)
                                },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .menuAnchor(MenuAnchorType.PrimaryEditable)
                            )
                            ExposedDropdownMenu(
                                expanded = regionDropdownExpanded,
                                onDismissRequest = { regionDropdownExpanded = false }
                            ) {
                                WalletConstants.COMMON_AWS_REGIONS.forEach { preset ->
                                    DropdownMenuItem(
                                        text = { Text(preset) },
                                        onClick = {
                                            region = preset
                                            regionDropdownExpanded = false
                                        }
                                    )
                                }
                            }
                        }
                        OutlinedButton(
                            onClick = {
                                val candidate = buildCandidateConfig()
                                if (!candidate.awsCredentials.isComplete) {
                                    awsTestResult = false to "Fill in Access Key ID, Secret Key, and Region"
                                } else {
                                    onTestAws(candidate) { ok, msg -> awsTestResult = ok to msg }
                                }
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

            // Step 2: Device Configuration Password
            Text(
                text = "2. Device Configuration Key",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold
            )
            Text(
                text = "Enter your device configuration password (use the same one as your desktop CLI to share a cloud wallet), or import secretwallet.json.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            OutlinedButton(
                onClick = { importConfigLauncher.launch(arrayOf("application/json", "*/*")) },
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Default.FileOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.size(8.dp))
                Text(
                    if (importedSaltKey != null) "Imported key from secretwallet.json (tap to replace)"
                    else "Import existing secretwallet.json"
                )
            }

            if (importedSaltKey == null) {
                PasswordTextField(
                    value = devicePassword,
                    onValueChange = { devicePassword = it; localError = null },
                    label = "Device configuration password"
                )
                PasswordStrengthChecklist(password = devicePassword)
                PasswordTextField(
                    value = confirmDevicePassword,
                    onValueChange = { confirmDevicePassword = it; localError = null },
                    label = "Confirm device password"
                )
            } else {
                Text(
                    text = "Device salt key loaded from secretwallet.json.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.tertiary
                )
            }

            val err = localError ?: uiState.errorMessage
            if (err != null) {
                Text(
                    text = err,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall
                )
            }

            Button(
                onClick = {
                    val candidate = buildCandidateConfig()
                    if (storageType == StorageType.AWS_DYNAMO && !candidate.awsCredentials.isComplete) {
                        localError = "Please enter AWS Access Key ID, Secret Access Key, and Region."
                        return@Button
                    }
                    if (importedSaltKey == null) {
                        val check = PasswordPolicy.validate(devicePassword)
                        if (!check.isValid) {
                            localError = check.firstError
                            return@Button
                        }
                        if (devicePassword != confirmDevicePassword) {
                            localError = "Device passwords do not match."
                            return@Button
                        }
                    }
                    onCompleteSetup(candidate, devicePassword.ifBlank { null }, importedSaltKey)
                },
                enabled = !uiState.isLoading,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp)
            ) {
                if (uiState.isLoading) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimary
                    )
                } else {
                    Text("Complete Setup")
                }
            }

            Spacer(Modifier.height(24.dp))
        }
    }
}
