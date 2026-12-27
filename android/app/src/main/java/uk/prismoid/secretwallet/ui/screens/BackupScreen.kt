package uk.prismoid.secretwallet.ui.screens

import android.net.Uri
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
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Backup
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Upload
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import uk.prismoid.secretwallet.model.StorageType
import uk.prismoid.secretwallet.model.TableBackup
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

private sealed interface RestoreConfirmation {
    data class Specific(val backup: TableBackup) : RestoreConfirmation
    data class Latest(val nameFilter: String?) : RestoreConfirmation
}

private val BACKUP_DISPLAY_TIME_FORMAT: DateTimeFormatter =
    DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault())

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BackupScreen(
    isLoading: Boolean,
    storageType: StorageType,
    tableName: String,
    tableBackups: List<TableBackup>,
    isBackupsLoading: Boolean,
    onRefreshTableBackups: (nameFilter: String?) -> Unit,
    onCreateTableBackup: (backupName: String?, activeFilter: String?) -> Unit,
    onRestoreLatestTableBackup: (nameFilter: String?) -> Unit,
    onRestoreTableBackup: (TableBackup) -> Unit,
    onExportEncryptedJson: (Uri) -> Unit,
    onExportDecryptedJson: (Uri) -> Unit,
    onExportPlainTextDump: (Uri) -> Unit,
    onImportEncryptedJson: (Uri) -> Unit,
    onImportDecryptedJson: (Uri) -> Unit,
    onExportConfigJson: (Uri) -> Unit,
    onBack: () -> Unit
) {
    var pendingDecryptedWarning by remember { mutableStateOf<(() -> Unit)?>(null) }
    var pendingRestore by remember { mutableStateOf<RestoreConfirmation?>(null) }
    var backupNameInput by remember { mutableStateOf("") }
    var filterInput by remember { mutableStateOf("") }

    val isBusy = isLoading || isBackupsLoading

    LaunchedEffect(storageType, tableName) {
        onRefreshTableBackups(null)
    }

    val exportEncLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri -> uri?.let(onExportEncryptedJson) }

    val exportDecLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri -> uri?.let(onExportDecryptedJson) }

    val exportDumpLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri -> uri?.let(onExportPlainTextDump) }

    val exportConfigLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri -> uri?.let(onExportConfigJson) }

    val importEncLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri -> uri?.let(onImportEncryptedJson) }

    val importDecLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri -> uri?.let(onImportDecryptedJson) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Backup & Restore") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                }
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
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            if (isLoading) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }

            // Native Table Backup & Restore section (matches CLI backup, blist, restore)
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Table Backups (${storageType.displayName})",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Create, list, and restore native backups of table '$tableName' (matches CLI 'backup', 'blist', and 'restore').",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    OutlinedTextField(
                        value = backupNameInput,
                        onValueChange = { backupNameInput = it },
                        label = { Text("Backup name (optional)") },
                        placeholder = { Text("backup") },
                        singleLine = true,
                        enabled = !isBusy,
                        modifier = Modifier.fillMaxWidth()
                    )

                    Button(
                        onClick = {
                            val requestedName = backupNameInput.trim().ifEmpty { null }
                            val activeFilter = filterInput.trim().ifEmpty { null }
                            onCreateTableBackup(requestedName, activeFilter)
                        },
                        enabled = !isBusy,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Backup, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(8.dp))
                        Text("Create Table Backup")
                    }

                    HorizontalDivider(modifier = Modifier.padding(vertical = 2.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = "Available Backups (${tableBackups.size})",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold
                        )
                        IconButton(
                            onClick = {
                                onRefreshTableBackups(filterInput.trim().ifEmpty { null })
                            },
                            enabled = !isBusy
                        ) {
                            Icon(Icons.Default.Refresh, contentDescription = "Refresh backups")
                        }
                    }

                    OutlinedTextField(
                        value = filterInput,
                        onValueChange = { filterInput = it },
                        label = { Text("Filter by name prefix") },
                        placeholder = { Text("All backups") },
                        singleLine = true,
                        enabled = !isBusy,
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                        keyboardActions = KeyboardActions(
                            onSearch = {
                                onRefreshTableBackups(filterInput.trim().ifEmpty { null })
                            }
                        ),
                        trailingIcon = {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                if (filterInput.isNotEmpty()) {
                                    IconButton(
                                        onClick = {
                                            filterInput = ""
                                            onRefreshTableBackups(null)
                                        },
                                        enabled = !isBusy
                                    ) {
                                        Icon(Icons.Default.Close, contentDescription = "Clear filter")
                                    }
                                }
                                IconButton(
                                    onClick = {
                                        onRefreshTableBackups(filterInput.trim().ifEmpty { null })
                                    },
                                    enabled = !isBusy
                                ) {
                                    Icon(Icons.Default.Search, contentDescription = "Filter backups")
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )

                    if (isBackupsLoading) {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    }

                    OutlinedButton(
                        onClick = {
                            val activeFilter = filterInput.trim().ifEmpty { null }
                            pendingRestore = RestoreConfirmation.Latest(activeFilter)
                        },
                        enabled = !isBusy && tableBackups.isNotEmpty(),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Restore, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(8.dp))
                        Text(
                            if (filterInput.isBlank()) "Restore Latest Backup"
                            else "Restore Latest Matching '${filterInput.trim()}'"
                        )
                    }

                    if (!isBackupsLoading && tableBackups.isEmpty()) {
                        Text(
                            text = if (filterInput.isBlank()) {
                                "No table backups found."
                            } else {
                                "No backups starting with '${filterInput.trim()}'."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        tableBackups.forEachIndexed { index, backup ->
                            if (index > 0) {
                                HorizontalDivider()
                            }
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = backup.name,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.Medium,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = formatBackupTimestamp(backup.createdEpochMillis),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                TextButton(
                                    onClick = {
                                        pendingRestore = RestoreConfirmation.Specific(backup)
                                    },
                                    enabled = !isBusy
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.Restore,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp)
                                    )
                                    Spacer(Modifier.size(4.dp))
                                    Text("Restore")
                                }
                            }
                        }
                    }
                }
            }

            // Export section
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Export / Save Wallet",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Fully compatible with desktop CLI 'secret_wallet save' and 'secret_wallet dump'.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Button(
                        onClick = { exportEncLauncher.launch("secretwallet-encrypted.json") },
                        enabled = !isBusy,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Upload, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(8.dp))
                        Text("Save Encrypted JSON (Recommended)")
                    }
                    OutlinedButton(
                        onClick = {
                            pendingDecryptedWarning = {
                                exportDecLauncher.launch("secretwallet-decrypted.json")
                            }
                        },
                        enabled = !isBusy,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Warning, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(8.dp))
                        Text("Save Decrypted JSON")
                    }
                    OutlinedButton(
                        onClick = {
                            pendingDecryptedWarning = {
                                exportDumpLauncher.launch("secretwallet-dump.txt")
                            }
                        },
                        enabled = !isBusy,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Warning, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(8.dp))
                        Text("Dump Plaintext Report (.txt)")
                    }
                }
            }

            // Import section
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Import / Load Wallet",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Compatible with desktop 'secret_wallet load'. Existing (domain, access) secrets are never overwritten.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Button(
                        onClick = { importEncLauncher.launch(arrayOf("application/json", "*/*")) },
                        enabled = !isBusy,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Download, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(8.dp))
                        Text("Load Encrypted JSON")
                    }
                    OutlinedButton(
                        onClick = { importDecLauncher.launch(arrayOf("application/json", "*/*")) },
                        enabled = !isBusy,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Download, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(8.dp))
                        Text("Load Decrypted JSON (Encrypts on Import)")
                    }
                }
            }

            // Desktop config sharing
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "Desktop CLI Configuration",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Export secretwallet.json (device salt key, table name, storage settings) to pair a desktop installation.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    OutlinedButton(
                        onClick = { exportConfigLauncher.launch("secretwallet.json") },
                        enabled = !isBusy,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Export secretwallet.json")
                    }
                }
            }

            Spacer(Modifier.height(16.dp))
        }
    }

    pendingRestore?.let { request ->
        val targetDescription = when (request) {
            is RestoreConfirmation.Specific -> "'${request.backup.name}'"
            is RestoreConfirmation.Latest -> if (request.nameFilter.isNullOrBlank()) {
                "the most recent available backup"
            } else {
                "the most recent backup starting with '${request.nameFilter}'"
            }
        }
        val warningDetail = if (storageType == StorageType.AWS_DYNAMO) {
            "On AWS DynamoDB, the existing table '$tableName' will be deleted and recreated from $targetDescription. This may take a minute and cannot be undone."
        } else {
            "This will replace your current local SQLite database with $targetDescription. Any changes made since that backup will be lost."
        }
        AlertDialog(
            onDismissRequest = { pendingRestore = null },
            title = { Text("Restore Table Backup?") },
            text = { Text(warningDetail) },
            confirmButton = {
                TextButton(
                    onClick = {
                        val confirmed = request
                        pendingRestore = null
                        when (confirmed) {
                            is RestoreConfirmation.Specific -> onRestoreTableBackup(confirmed.backup)
                            is RestoreConfirmation.Latest -> onRestoreLatestTableBackup(confirmed.nameFilter)
                        }
                    }
                ) {
                    Text("Restore", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingRestore = null }) { Text("Cancel") }
            }
        )
    }

    pendingDecryptedWarning?.let { proceed ->
        AlertDialog(
            onDismissRequest = { pendingDecryptedWarning = null },
            title = { Text("Unencrypted Export Warning") },
            text = {
                Text("This file will contain all your secrets in plain text. Secure or delete it promptly after use.")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        pendingDecryptedWarning = null
                        proceed()
                    }
                ) {
                    Text("Continue", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDecryptedWarning = null }) { Text("Cancel") }
            }
        )
    }
}

private fun formatBackupTimestamp(epochMillis: Long?): String {
    if (epochMillis == null || epochMillis <= 0L) return "Unknown time"
    return BACKUP_DISPLAY_TIME_FORMAT.format(Instant.ofEpochMilli(epochMillis))
}
