package uk.prismoid.secretwallet.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.RadioButtonUnchecked
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import uk.prismoid.secretwallet.crypto.PasswordPolicy
import uk.prismoid.secretwallet.model.WalletConstants
import uk.prismoid.secretwallet.ui.PasswordPromptState

@Composable
fun PasswordTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    isError: Boolean = false,
    supportingText: String? = null
) {
    var visible by remember { mutableStateOf(false) }
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        singleLine = true,
        isError = isError,
        supportingText = supportingText?.let { msg -> { Text(msg) } },
        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
        trailingIcon = {
            IconButton(onClick = { visible = !visible }) {
                Icon(
                    imageVector = if (visible) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                    contentDescription = if (visible) "Hide password" else "Show password"
                )
            }
        },
        modifier = modifier.fillMaxWidth()
    )
}

@Composable
fun PasswordStrengthChecklist(password: String, modifier: Modifier = Modifier) {
    val hasLength = password.length >= WalletConstants.PWD_MIN_LENGTH
    val hasUpper = password.any { it.isUpperCase() }
    val hasDigit = password.any { it.isDigit() }
    val hasSpecial = password.any { !it.isLetterOrDigit() && !it.isWhitespace() }

    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(4.dp)) {
        PolicyRow("At least ${WalletConstants.PWD_MIN_LENGTH} characters", hasLength)
        PolicyRow("At least 1 uppercase letter", hasUpper)
        PolicyRow("At least 1 number", hasDigit)
        PolicyRow("At least 1 special character (!@#\$...)", hasSpecial)
    }
}

@Composable
private fun PolicyRow(label: String, satisfied: Boolean) {
    val color = if (satisfied) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.onSurfaceVariant
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Icon(
            imageVector = if (satisfied) Icons.Default.CheckCircle else Icons.Default.RadioButtonUnchecked,
            contentDescription = null,
            tint = color,
            modifier = Modifier.size(16.dp)
        )
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = color
        )
    }
}

@Composable
fun UnlockPasswordDialog(
    prompt: PasswordPromptState,
    onConfirm: (String) -> Unit,
    onDismiss: () -> Unit
) {
    var pwd by remember { mutableStateOf("") }
    var confirmPwd by remember { mutableStateOf("") }
    var validationError by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(prompt.title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(prompt.subtitle, style = MaterialTheme.typography.bodyMedium)
                PasswordTextField(
                    value = pwd,
                    onValueChange = {
                        pwd = it
                        validationError = null
                    },
                    label = "Memorable password",
                    isError = validationError != null
                )
                if (prompt.requireStrongConfirmation) {
                    PasswordStrengthChecklist(password = pwd)
                    PasswordTextField(
                        value = confirmPwd,
                        onValueChange = {
                            confirmPwd = it
                            validationError = null
                        },
                        label = "Confirm memorable password",
                        isError = validationError != null
                    )
                }
                val err = validationError ?: prompt.error
                if (err != null) {
                    Text(
                        text = err,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    if (pwd.isEmpty()) {
                        validationError = "Password cannot be empty"
                        return@TextButton
                    }
                    if (prompt.requireStrongConfirmation) {
                        val check = PasswordPolicy.validate(pwd)
                        if (!check.isValid) {
                            validationError = check.firstError
                            return@TextButton
                        }
                        if (pwd != confirmPwd) {
                            validationError = "The two passwords do not match"
                            return@TextButton
                        }
                    }
                    onConfirm(pwd)
                }
            ) {
                Text("Unlock")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        }
    )
}

@Composable
fun RenameSecretDialog(
    currentDomain: String,
    currentAccess: String,
    onConfirm: (newDomain: String, newAccess: String) -> Unit,
    onDismiss: () -> Unit
) {
    var domain by remember { mutableStateOf(currentDomain) }
    var access by remember { mutableStateOf(currentAccess) }
    var error by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Rename Secret") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = domain,
                    onValueChange = {
                        domain = it
                        error = null
                    },
                    label = { Text("Domain") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = access,
                    onValueChange = {
                        access = it
                        error = null
                    },
                    label = { Text("Access") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                if (error != null) {
                    Text(
                        text = error!!,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    val d = domain.trim()
                    val a = access.trim()
                    when {
                        d.isEmpty() || a.isEmpty() -> error = "Both domain and access are required"
                        d == currentDomain && a == currentAccess -> error = "New values are identical to originals"
                        else -> onConfirm(d, a)
                    }
                }
            ) {
                Text("Rename")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        }
    )
}

@Composable
fun ReconfPasswordDialog(
    isDevicePassword: Boolean,
    onConfirm: (existingMemorable: String, newPassword: String) -> Unit,
    onDismiss: () -> Unit
) {
    var existingMem by remember { mutableStateOf("") }
    var newPwd by remember { mutableStateOf("") }
    var confirmNewPwd by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }

    val targetLabel = if (isDevicePassword) "New device password" else "New memorable password"

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                if (isDevicePassword) "Reconfigure Device Password"
                else "Reconfigure Memorable Password"
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "All secrets will be backed up and re-encrypted with the new key. Do not close the app until complete.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                PasswordTextField(
                    value = existingMem,
                    onValueChange = {
                        existingMem = it
                        error = null
                    },
                    label = "Current memorable password"
                )
                Spacer(modifier = Modifier.height(2.dp))
                PasswordTextField(
                    value = newPwd,
                    onValueChange = {
                        newPwd = it
                        error = null
                    },
                    label = targetLabel
                )
                PasswordStrengthChecklist(password = newPwd)
                PasswordTextField(
                    value = confirmNewPwd,
                    onValueChange = {
                        confirmNewPwd = it
                        error = null
                    },
                    label = "Confirm $targetLabel"
                )
                if (error != null) {
                    Text(
                        text = error!!,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    if (existingMem.isEmpty()) {
                        error = "Enter your current memorable password"
                        return@TextButton
                    }
                    val check = PasswordPolicy.validate(newPwd)
                    if (!check.isValid) {
                        error = check.firstError
                        return@TextButton
                    }
                    if (newPwd != confirmNewPwd) {
                        error = "New passwords do not match"
                        return@TextButton
                    }
                    onConfirm(existingMem, newPwd)
                }
            ) {
                Text("Re-encrypt")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        }
    )
}

@Composable
fun ConfigureDevicePasswordDialog(
    onConfirm: (newDevicePassword: String) -> Unit,
    onDismiss: () -> Unit
) {
    var warningConfirmed by remember { mutableStateOf(false) }
    var newPwd by remember { mutableStateOf("") }
    var confirmNewPwd by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }

    if (!warningConfirmed) {
        AlertDialog(
            onDismissRequest = onDismiss,
            icon = {
                Icon(
                    imageVector = Icons.Default.Warning,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error
                )
            },
            title = { Text("Change Device Password Without Re-encrypting?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "Changing the device password without re-encrypting the secrets is dangerous: all existing secrets will become unreadable if they were not previously encrypted with the new device password.",
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Text(
                        text = "Only proceed if another device sharing the same table has already re-encrypted the secrets with the new device password (e.g. via 'reconf -d').",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = { warningConfirmed = true }) {
                    Text("Continue", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = onDismiss) {
                    Text("Cancel")
                }
            }
        )
    } else {
        AlertDialog(
            onDismissRequest = onDismiss,
            title = { Text("Configure Device Password") },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Secrets in the table will NOT be re-encrypted. Only this device's local encryption key will be updated.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                    PasswordTextField(
                        value = newPwd,
                        onValueChange = {
                            newPwd = it
                            error = null
                        },
                        label = "New device password"
                    )
                    PasswordStrengthChecklist(password = newPwd)
                    PasswordTextField(
                        value = confirmNewPwd,
                        onValueChange = {
                            confirmNewPwd = it
                            error = null
                        },
                        label = "Confirm new device password"
                    )
                    if (error != null) {
                        Text(
                            text = error!!,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val check = PasswordPolicy.validate(newPwd)
                        if (!check.isValid) {
                            error = check.firstError
                            return@TextButton
                        }
                        if (newPwd != confirmNewPwd) {
                            error = "New passwords do not match"
                            return@TextButton
                        }
                        onConfirm(newPwd)
                    }
                ) {
                    Text("Update Key")
                }
            },
            dismissButton = {
                TextButton(onClick = onDismiss) {
                    Text("Cancel")
                }
            }
        )
    }
}
