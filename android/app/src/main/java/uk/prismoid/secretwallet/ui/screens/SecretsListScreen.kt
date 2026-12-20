package uk.prismoid.secretwallet.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Backup
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Cloud
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.DriveFileRenameOutline
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Card
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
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
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import uk.prismoid.secretwallet.BuildConfig
import uk.prismoid.secretwallet.model.SecretKey
import uk.prismoid.secretwallet.model.StorageType
import uk.prismoid.secretwallet.ui.WalletUiState
import uk.prismoid.secretwallet.ui.components.RenameSecretDialog

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecretsListScreen(
    uiState: WalletUiState,
    onRefresh: () -> Unit,
    onOpenSecret: (domain: String, access: String) -> Unit,
    onAddSecret: () -> Unit,
    onRenameSecret: (domain: String, access: String, newDomain: String, newAccess: String) -> Unit,
    onDeleteSecret: (domain: String, access: String) -> Unit,
    onDeleteDomain: (domain: String) -> Unit,
    onToggleLock: () -> Unit,
    onOpenBackup: () -> Unit,
    onOpenSettings: () -> Unit
) {
    var searchQuery by remember { mutableStateOf("") }
    var selectedDomain by remember { mutableStateOf<String?>(null) }

    var renameTarget by remember { mutableStateOf<SecretKey?>(null) }
    var deleteTarget by remember { mutableStateOf<SecretKey?>(null) }
    var deleteDomainTarget by remember { mutableStateOf<String?>(null) }

    val domains = remember(uiState.secrets) {
        uiState.secrets.map { it.domain }.distinct().sorted()
    }

    val filteredSecrets = remember(uiState.secrets, searchQuery, selectedDomain) {
        val needle = searchQuery.trim().lowercase()
        uiState.secrets.filter { item ->
            val domainMatch = selectedDomain == null || item.domain == selectedDomain
            val textMatch = needle.isEmpty() ||
                item.domain.lowercase().contains(needle) ||
                item.access.lowercase().contains(needle)
            domainMatch && textMatch
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Row(
                            verticalAlignment = Alignment.Bottom,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text(
                                text = "Secret Wallet",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = "v${BuildConfig.VERSION_NAME}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1
                            )
                        }
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Icon(
                                imageVector = if (uiState.config.storageType == StorageType.AWS_DYNAMO) {
                                    Icons.Default.Cloud
                                } else {
                                    Icons.Default.PhoneAndroid
                                },
                                contentDescription = null,
                                modifier = Modifier.size(13.dp),
                                tint = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                text = "${uiState.config.storageType.displayName} • ${uiState.secrets.size} secrets",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                },
                actions = {
                    AssistChip(
                        onClick = onToggleLock,
                        label = {
                            Text(
                                if (uiState.session.isUnlocked) "${uiState.session.remainingSeconds}s"
                                else "Locked"
                            )
                        },
                        leadingIcon = {
                            Icon(
                                imageVector = if (uiState.session.isUnlocked) Icons.Default.LockOpen else Icons.Default.Lock,
                                contentDescription = if (uiState.session.isUnlocked) "Lock wallet" else "Unlock wallet",
                                modifier = Modifier.size(16.dp)
                            )
                        }
                    )
                    IconButton(onClick = onOpenBackup) {
                        Icon(Icons.Default.Backup, contentDescription = "Backup & Restore")
                    }
                    IconButton(onClick = onOpenSettings) {
                        Icon(Icons.Default.Settings, contentDescription = "Settings")
                    }
                }
            )
        },
        floatingActionButton = {
            FloatingActionButton(onClick = onAddSecret) {
                Icon(Icons.Default.Add, contentDescription = "Add secret")
            }
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            if (uiState.isLoading) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }

            // Search bar
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = { Text("Search domain or access...") },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                trailingIcon = {
                    if (searchQuery.isNotEmpty()) {
                        IconButton(onClick = { searchQuery = "" }) {
                            Icon(Icons.Default.Close, contentDescription = "Clear search")
                        }
                    }
                },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp)
            )

            // Domain filter chips
            if (domains.isNotEmpty()) {
                LazyRow(
                    contentPadding = PaddingValues(horizontal = 16.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.padding(bottom = 8.dp)
                ) {
                    item {
                        FilterChip(
                            selected = selectedDomain == null,
                            onClick = { selectedDomain = null },
                            label = { Text("All (${uiState.secrets.size})") }
                        )
                    }
                    items(domains) { dom ->
                        val count = uiState.secrets.count { it.domain == dom }
                        FilterChip(
                            selected = selectedDomain == dom,
                            onClick = {
                                selectedDomain = if (selectedDomain == dom) null else dom
                            },
                            label = { Text("$dom ($count)") }
                        )
                    }
                }
            }

            PullToRefreshBox(
                isRefreshing = uiState.isRefreshing,
                onRefresh = onRefresh,
                modifier = Modifier.fillMaxSize()
            ) {
                if (filteredSecrets.isEmpty() && !uiState.isLoading) {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(32.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.Key,
                                contentDescription = null,
                                modifier = Modifier.size(48.dp),
                                tint = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                text = if (uiState.secrets.isEmpty()) "Your wallet is empty" else "No matching secrets",
                                style = MaterialTheme.typography.titleMedium
                            )
                            Text(
                                text = if (uiState.secrets.isEmpty()) {
                                    "Tap + to add your first secret or import a JSON backup from the desktop CLI."
                                } else {
                                    "Try clearing your search or domain filter."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            if (uiState.secrets.isEmpty()) {
                                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                    OutlinedButton(onClick = onOpenBackup) {
                                        Text("Import Backup")
                                    }
                                    OutlinedButton(onClick = onAddSecret) {
                                        Text("Add Secret")
                                    }
                                }
                            }
                        }
                    }
                } else {
                    LazyColumn(
                        contentPadding = PaddingValues(
                            start = 16.dp,
                            end = 16.dp,
                            top = 4.dp,
                            bottom = 88.dp
                        ),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.fillMaxSize()
                    ) {
                        items(filteredSecrets, key = { "${it.domain}\u0000${it.access}" }) { item ->
                            SecretKeyRow(
                                secretKey = item,
                                onClick = { onOpenSecret(item.domain, item.access) },
                                onRename = { renameTarget = item },
                                onDelete = { deleteTarget = item },
                                onDeleteDomain = { deleteDomainTarget = item.domain }
                            )
                        }
                    }
                }
            }
        }
    }

    renameTarget?.let { target ->
        RenameSecretDialog(
            currentDomain = target.domain,
            currentAccess = target.access,
            onConfirm = { newD, newA ->
                renameTarget = null
                onRenameSecret(target.domain, target.access, newD, newA)
            },
            onDismiss = { renameTarget = null }
        )
    }

    deleteTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { deleteTarget = null },
            title = { Text("Delete Secret?") },
            text = { Text("Permanently delete '${target.domain} / ${target.access}'? This cannot be undone.") },
            confirmButton = {
                TextButton(
                    onClick = {
                        deleteTarget = null
                        onDeleteSecret(target.domain, target.access)
                    }
                ) {
                    Text("Delete", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { deleteTarget = null }) { Text("Cancel") }
            }
        )
    }

    deleteDomainTarget?.let { dom ->
        val count = uiState.secrets.count { it.domain == dom }
        AlertDialog(
            onDismissRequest = { deleteDomainTarget = null },
            title = { Text("Delete Entire Domain?") },
            text = { Text("Permanently delete all $count secret(s) under domain '$dom'?") },
            confirmButton = {
                TextButton(
                    onClick = {
                        deleteDomainTarget = null
                        if (selectedDomain == dom) selectedDomain = null
                        onDeleteDomain(dom)
                    }
                ) {
                    Text("Delete All", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { deleteDomainTarget = null }) { Text("Cancel") }
            }
        )
    }
}

@Composable
private fun SecretKeyRow(
    secretKey: SecretKey,
    onClick: () -> Unit,
    onRename: () -> Unit,
    onDelete: () -> Unit,
    onDeleteDomain: () -> Unit
) {
    var menuExpanded by remember { mutableStateOf(false) }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = secretKey.domain,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.primary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = secretKey.access,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Box {
                IconButton(onClick = { menuExpanded = true }) {
                    Icon(Icons.Default.MoreVert, contentDescription = "Actions")
                }
                DropdownMenu(
                    expanded = menuExpanded,
                    onDismissRequest = { menuExpanded = false }
                ) {
                    DropdownMenuItem(
                        text = { Text("Rename") },
                        leadingIcon = { Icon(Icons.Default.DriveFileRenameOutline, null) },
                        onClick = { menuExpanded = false; onRename() }
                    )
                    DropdownMenuItem(
                        text = { Text("Delete secret") },
                        leadingIcon = { Icon(Icons.Default.Delete, null) },
                        onClick = { menuExpanded = false; onDelete() }
                    )
                    DropdownMenuItem(
                        text = { Text("Delete all in '${secretKey.domain}'") },
                        leadingIcon = { Icon(Icons.Default.Delete, null) },
                        onClick = { menuExpanded = false; onDeleteDomain() }
                    )
                }
            }
        }
    }
}
