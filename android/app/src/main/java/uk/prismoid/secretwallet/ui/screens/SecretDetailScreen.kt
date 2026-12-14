package uk.prismoid.secretwallet.ui.screens

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.DriveFileRenameOutline
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import uk.prismoid.secretwallet.ui.WalletUiState
import uk.prismoid.secretwallet.ui.components.RenameSecretDialog

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecretDetailScreen(
    domain: String,
    access: String,
    uiState: WalletUiState,
    onLoadSecret: () -> Unit,
    onBack: () -> Unit,
    onEdit: () -> Unit,
    onRename: (newDomain: String, newAccess: String) -> Unit,
    onDelete: () -> Unit,
    onDeleteInfoKey: (String) -> Unit
) {
    val context = LocalContext.current
    var showPassword by remember { mutableStateOf(false) }
    var showRenameDialog by remember { mutableStateOf(false) }
    var showDeleteDialog by remember { mutableStateOf(false) }
    var deleteInfoKeyTarget by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(domain, access) {
        val current = uiState.selectedSecret
        if (current == null || current.domain != domain || current.access != access) {
            onLoadSecret()
        }
    }

    val secret = uiState.selectedSecret?.takeIf { it.domain == domain && it.access == access }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(domain, maxLines = 1) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                actions = {
                    if (secret != null) {
                        IconButton(onClick = onEdit) {
                            Icon(Icons.Default.Edit, contentDescription = "Edit secret")
                        }
                        IconButton(onClick = { showRenameDialog = true }) {
                            Icon(Icons.Default.DriveFileRenameOutline, contentDescription = "Rename secret")
                        }
                        IconButton(onClick = { showDeleteDialog = true }) {
                            Icon(Icons.Default.Delete, contentDescription = "Delete secret")
                        }
                    }
                }
            )
        }
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            when {
                uiState.isLoading -> {
                    CircularProgressIndicator(modifier = Modifier.align(Alignment.Center))
                }
                secret == null -> {
                    Column(
                        modifier = Modifier
                            .align(Alignment.Center)
                            .padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Text(
                            text = uiState.detailError ?: "Unlock wallet to view this secret.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = if (uiState.detailError != null) MaterialTheme.colorScheme.error
                            else MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Button(onClick = onLoadSecret) {
                            Icon(Icons.Default.LockOpen, contentDescription = null)
                            Spacer(Modifier.size(8.dp))
                            Text("Unlock & Decrypt")
                        }
                    }
                }
                else -> {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .verticalScroll(rememberScrollState())
                            .padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(14.dp)
                    ) {
                        // Header card
                        Card(
                            colors = CardDefaults.cardColors(
                                containerColor = MaterialTheme.colorScheme.primaryContainer
                            ),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Text(
                                    text = secret.domain,
                                    style = MaterialTheme.typography.headlineSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer
                                )
                                Text(
                                    text = secret.access,
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.9f)
                                )
                                if (secret.timestamp.isNotBlank()) {
                                    Text(
                                        text = "Updated: ${secret.timestamp}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.8f)
                                    )
                                }
                            }
                        }

                        // Credentials card
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(12.dp)
                            ) {
                                Text(
                                    text = "Credentials",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold
                                )
                                CopyableFieldRow(
                                    label = "User ID / Login",
                                    value = secret.userId.ifEmpty { "—" },
                                    canCopy = secret.userId.isNotEmpty(),
                                    onCopy = { copyToClipboard(context, "User ID", secret.userId, sensitive = false) }
                                )
                                HorizontalDivider()
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = "Password",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                        Text(
                                            text = when {
                                                secret.password.isEmpty() -> "—"
                                                showPassword -> secret.password
                                                else -> "•".repeat(secret.password.length.coerceIn(8, 20))
                                            },
                                            style = MaterialTheme.typography.bodyLarge,
                                            fontFamily = if (showPassword) FontFamily.Monospace else FontFamily.Default
                                        )
                                    }
                                    if (secret.password.isNotEmpty()) {
                                        IconButton(onClick = { showPassword = !showPassword }) {
                                            Icon(
                                                imageVector = if (showPassword) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                                contentDescription = if (showPassword) "Hide password" else "Show password"
                                            )
                                        }
                                        IconButton(
                                            onClick = {
                                                copyToClipboard(context, "Password", secret.password, sensitive = true)
                                            }
                                        ) {
                                            Icon(Icons.Default.ContentCopy, contentDescription = "Copy password")
                                        }
                                    }
                                }
                            }
                        }

                        // Extra Info card
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Text(
                                    text = "Extra Info (${secret.info.size})",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold
                                )
                                if (secret.info.isEmpty()) {
                                    Text(
                                        text = "No extra fields. Tap Edit to add notes, account numbers, or PINs.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                } else {
                                    val sortedKeys = secret.info.keys.sorted()
                                    sortedKeys.forEachIndexed { index, key ->
                                        val value = secret.info[key].orEmpty()
                                        if (index > 0) HorizontalDivider()
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(
                                                    text = key,
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                                )
                                                Text(
                                                    text = value,
                                                    style = MaterialTheme.typography.bodyLarge
                                                )
                                            }
                                            IconButton(
                                                onClick = { copyToClipboard(context, key, value, sensitive = true) }
                                            ) {
                                                Icon(Icons.Default.ContentCopy, contentDescription = "Copy $key")
                                            }
                                            IconButton(onClick = { deleteInfoKeyTarget = key }) {
                                                Icon(Icons.Default.Delete, contentDescription = "Remove $key")
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        Spacer(Modifier.height(16.dp))
                    }
                }
            }
        }
    }

    if (showRenameDialog) {
        RenameSecretDialog(
            currentDomain = domain,
            currentAccess = access,
            onConfirm = { newD, newA ->
                showRenameDialog = false
                onRename(newD, newA)
            },
            onDismiss = { showRenameDialog = false }
        )
    }

    if (showDeleteDialog) {
        AlertDialog(
            onDismissRequest = { showDeleteDialog = false },
            title = { Text("Delete Secret?") },
            text = { Text("Permanently delete '$domain / $access'?") },
            confirmButton = {
                TextButton(
                    onClick = {
                        showDeleteDialog = false
                        onDelete()
                    }
                ) {
                    Text("Delete", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteDialog = false }) { Text("Cancel") }
            }
        )
    }

    deleteInfoKeyTarget?.let { keyToRemove ->
        AlertDialog(
            onDismissRequest = { deleteInfoKeyTarget = null },
            title = { Text("Remove Info Field?") },
            text = { Text("Remove '$keyToRemove' from '$domain / $access'?") },
            confirmButton = {
                TextButton(
                    onClick = {
                        deleteInfoKeyTarget = null
                        onDeleteInfoKey(keyToRemove)
                    }
                ) {
                    Text("Remove", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { deleteInfoKeyTarget = null }) { Text("Cancel") }
            }
        )
    }
}

@Composable
private fun CopyableFieldRow(
    label: String,
    value: String,
    canCopy: Boolean,
    onCopy: () -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(text = value, style = MaterialTheme.typography.bodyLarge)
        }
        if (canCopy) {
            IconButton(onClick = onCopy) {
                Icon(Icons.Default.ContentCopy, contentDescription = "Copy $label")
            }
        }
    }
}

private fun copyToClipboard(context: Context, label: String, text: String, sensitive: Boolean) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val clip = ClipData.newPlainText(label, text)
    if (sensitive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
    }
    clipboard.setPrimaryClip(clip)
    Toast.makeText(context, "$label copied to clipboard", Toast.LENGTH_SHORT).show()
}
