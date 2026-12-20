package uk.prismoid.secretwallet.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.AutoFixHigh
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import uk.prismoid.secretwallet.crypto.PasswordPolicy
import uk.prismoid.secretwallet.model.Secret
import uk.prismoid.secretwallet.ui.components.PasswordTextField

private data class InfoEntryDraft(
    val id: Int,
    val key: String,
    val value: String
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecretEditScreen(
    existingSecret: Secret?,
    existingDomains: List<String>,
    isLoading: Boolean,
    onSave: (Secret, isNew: Boolean) -> Unit,
    onBack: () -> Unit
) {
    val isEditing = existingSecret != null
    var domain by remember(existingSecret) { mutableStateOf(existingSecret?.domain.orEmpty()) }
    var access by remember(existingSecret) { mutableStateOf(existingSecret?.access.orEmpty()) }
    var userId by remember(existingSecret) { mutableStateOf(existingSecret?.userId.orEmpty()) }
    var password by remember(existingSecret) { mutableStateOf(existingSecret?.password.orEmpty()) }

    var nextId by remember { mutableStateOf(1) }
    val infoEntries = remember(existingSecret) {
        mutableStateListOf<InfoEntryDraft>().apply {
            existingSecret?.info?.entries?.sortedBy { it.key }?.forEach { (k, v) ->
                add(InfoEntryDraft(nextId++, k, v))
            }
        }
    }
    var validationError by remember { mutableStateOf<String?>(null) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(if (isEditing) "Edit Secret" else "New Secret") },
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
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            OutlinedTextField(
                value = domain,
                onValueChange = { domain = it; validationError = null },
                label = { Text("Domain *") },
                placeholder = { Text("e.g. banking, energy, email") },
                enabled = !isEditing,
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            if (!isEditing && existingDomains.isNotEmpty()) {
                LazyRow(
                    contentPadding = PaddingValues(vertical = 2.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    items(existingDomains) { dom ->
                        AssistChip(
                            onClick = { domain = dom; validationError = null },
                            label = { Text(dom) }
                        )
                    }
                }
            }

            OutlinedTextField(
                value = access,
                onValueChange = { access = it; validationError = null },
                label = { Text("Access *") },
                placeholder = { Text("e.g. smart energy, personal gmail") },
                enabled = !isEditing,
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            OutlinedTextField(
                value = userId,
                onValueChange = { userId = it },
                label = { Text("User ID / Login") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            PasswordTextField(
                value = password,
                onValueChange = { password = it },
                label = "Password"
            )

            OutlinedButton(
                onClick = { password = PasswordPolicy.generateStrongPassword(16) },
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Default.AutoFixHigh, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.size(8.dp))
                Text("Generate Strong Password")
            }

            Spacer(Modifier.height(4.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Extra Info Fields",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold
                )
                OutlinedButton(
                    onClick = { infoEntries.add(InfoEntryDraft(nextId++, "", "")) }
                ) {
                    Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.size(4.dp))
                    Text("Add Field")
                }
            }

            infoEntries.forEachIndexed { idx, entry ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedTextField(
                                value = entry.key,
                                onValueChange = { newK ->
                                    infoEntries[idx] = entry.copy(key = newK)
                                },
                                label = { Text("Field name") },
                                singleLine = true,
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(onClick = { infoEntries.removeAt(idx) }) {
                                Icon(Icons.Default.Delete, contentDescription = "Remove field")
                            }
                        }
                        OutlinedTextField(
                            value = entry.value,
                            onValueChange = { newV ->
                                infoEntries[idx] = entry.copy(value = newV)
                            },
                            label = { Text("Field value (encrypted)") },
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }
            }

            if (validationError != null) {
                Text(
                    text = validationError!!,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall
                )
            }

            Button(
                onClick = {
                    val d = domain.trim()
                    val a = access.trim()
                    if (d.isEmpty() || a.isEmpty()) {
                        validationError = "Both domain and access are required."
                        return@Button
                    }
                    val infoMap = LinkedHashMap<String, String>()
                    for (entry in infoEntries) {
                        val k = entry.key.trim()
                        if (k.isNotEmpty()) {
                            infoMap[k] = entry.value
                        }
                    }
                    onSave(
                        Secret(
                            domain = d,
                            access = a,
                            userId = userId,
                            password = password,
                            info = infoMap
                        ),
                        !isEditing
                    )
                },
                enabled = !isLoading,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp)
            ) {
                if (isLoading) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimary
                    )
                } else {
                    Text(if (isEditing) "Save Changes" else "Encrypt & Save Secret")
                }
            }

            Spacer(Modifier.height(24.dp))
        }
    }
}
