package uk.prismoid.secretwallet

import android.net.Uri
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import uk.prismoid.secretwallet.ui.WalletViewModel
import uk.prismoid.secretwallet.ui.components.UnlockPasswordDialog
import uk.prismoid.secretwallet.ui.screens.BackupScreen
import uk.prismoid.secretwallet.ui.screens.SecretDetailScreen
import uk.prismoid.secretwallet.ui.screens.SecretEditScreen
import uk.prismoid.secretwallet.ui.screens.SecretsListScreen
import uk.prismoid.secretwallet.ui.screens.SettingsScreen
import uk.prismoid.secretwallet.ui.screens.SetupScreen
import uk.prismoid.secretwallet.ui.theme.SecretWalletTheme

class MainActivity : ComponentActivity() {

    private val viewModel: WalletViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        setContent {
            val uiState by viewModel.uiState.collectAsStateWithLifecycle()

            LaunchedEffect(uiState.config.protectScreen) {
                if (uiState.config.protectScreen) {
                    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            }

            SecretWalletTheme {
                SecretWalletApp(viewModel = viewModel)
            }
        }
    }

    override fun onStop() {
        super.onStop()
        viewModel.onAppBackgrounded()
    }
}

private object Routes {
    const val SETUP = "setup"
    const val HOME = "home"
    const val DETAIL = "detail/{domain}/{access}"
    const val EDIT_NEW = "edit_new"
    const val EDIT_EXISTING = "edit_existing"
    const val BACKUP = "backup"
    const val SETTINGS = "settings"

    fun detail(domain: String, access: String): String {
        return "detail/${Uri.encode(domain)}/${Uri.encode(access)}"
    }
}

@Composable
private fun SecretWalletApp(viewModel: WalletViewModel) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val navController = rememberNavController()
    val currentBackStackEntry by navController.currentBackStackEntryAsState()
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(currentBackStackEntry?.destination?.route) {
        if (currentBackStackEntry?.destination?.route != Routes.SETTINGS && uiState.settingsUnlocked) {
            viewModel.lockSettings()
        }
    }

    LaunchedEffect(uiState.statusMessage, uiState.errorMessage) {
        val message = uiState.errorMessage ?: uiState.statusMessage
        if (message != null) {
            snackbarHostState.showSnackbar(
                message = message,
                duration = if (uiState.errorMessage != null) SnackbarDuration.Long else SnackbarDuration.Short
            )
            viewModel.clearMessages()
        }
    }

    val startDestination = remember {
        if (uiState.config.isConfigured) Routes.HOME else Routes.SETUP
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHostState) }
    ) { innerPadding ->
        val bottomPadding = PaddingValues(bottom = innerPadding.calculateBottomPadding())
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(bottomPadding)
                .consumeWindowInsets(bottomPadding)
        ) {
            NavHost(navController = navController, startDestination = startDestination) {
                composable(Routes.SETUP) {
                    SetupScreen(
                        uiState = uiState,
                        onTestAws = { cfg, cb -> viewModel.testAwsConnection(cfg, cb) },
                        onImportConfigUri = { uri, cb -> viewModel.importConfigFromUri(uri, cb) },
                        onCompleteSetup = { cfg, devicePwd, importedSalt ->
                            viewModel.completeInitialSetup(cfg, devicePwd, importedSalt) {
                                navController.navigate(Routes.HOME) {
                                    popUpTo(Routes.SETUP) { inclusive = true }
                                }
                            }
                        }
                    )
                }

                composable(Routes.HOME) {
                    SecretsListScreen(
                        uiState = uiState,
                        onRefresh = { viewModel.refreshSecrets(isPullRefresh = true) },
                        onOpenSecret = { domain, access ->
                            navController.navigate(Routes.detail(domain, access))
                        },
                        onAddSecret = {
                            viewModel.clearSelectedSecret()
                            navController.navigate(Routes.EDIT_NEW)
                        },
                        onRenameSecret = { d, a, newD, newA ->
                            viewModel.renameSecret(d, a, newD, newA)
                        },
                        onDeleteSecret = { d, a -> viewModel.deleteSecret(d, a) },
                        onDeleteDomain = { d -> viewModel.deleteDomain(d) },
                        onToggleLock = {
                            if (uiState.session.isUnlocked) viewModel.lockWallet()
                            else viewModel.promptUnlockOnly()
                        },
                        onOpenBackup = { navController.navigate(Routes.BACKUP) },
                        onOpenSettings = {
                            viewModel.lockSettings()
                            navController.navigate(Routes.SETTINGS)
                        }
                    )
                }

                composable(
                    route = Routes.DETAIL,
                    arguments = listOf(
                        navArgument("domain") { type = NavType.StringType },
                        navArgument("access") { type = NavType.StringType }
                    )
                ) { entry ->
                    val domain = Uri.decode(entry.arguments?.getString("domain").orEmpty())
                    val access = Uri.decode(entry.arguments?.getString("access").orEmpty())
                    SecretDetailScreen(
                        domain = domain,
                        access = access,
                        uiState = uiState,
                        onLoadSecret = { viewModel.openSecret(domain, access) },
                        onBack = {
                            viewModel.clearSelectedSecret()
                            navController.popBackStack()
                        },
                        onEdit = { navController.navigate(Routes.EDIT_EXISTING) },
                        onRename = { newD, newA ->
                            viewModel.renameSecret(domain, access, newD, newA) { renamedD, renamedA ->
                                navController.navigate(Routes.detail(renamedD, renamedA)) {
                                    popUpTo(Routes.HOME) { inclusive = false }
                                }
                            }
                        },
                        onDelete = {
                            viewModel.deleteSecret(domain, access) {
                                navController.popBackStack()
                            }
                        },
                        onDeleteInfoKey = { key -> viewModel.deleteInfoKey(domain, access, key) }
                    )
                }

                composable(Routes.EDIT_NEW) {
                    val domains = remember(uiState.secrets) {
                        uiState.secrets.map { it.domain }.distinct().sorted()
                    }
                    SecretEditScreen(
                        existingSecret = null,
                        existingDomains = domains,
                        isLoading = uiState.isLoading,
                        onSave = { secret, isNew ->
                            viewModel.saveSecret(secret, isNew) {
                                navController.popBackStack()
                            }
                        },
                        onBack = { navController.popBackStack() }
                    )
                }

                composable(Routes.EDIT_EXISTING) {
                    SecretEditScreen(
                        existingSecret = uiState.selectedSecret,
                        existingDomains = emptyList(),
                        isLoading = uiState.isLoading,
                        onSave = { secret, isNew ->
                            viewModel.saveSecret(secret, isNew) {
                                navController.popBackStack()
                            }
                        },
                        onBack = { navController.popBackStack() }
                    )
                }

                composable(Routes.BACKUP) {
                    BackupScreen(
                        isLoading = uiState.isLoading,
                        storageType = uiState.config.storageType,
                        tableName = uiState.config.tableName,
                        tableBackups = uiState.tableBackups,
                        isBackupsLoading = uiState.isBackupsLoading,
                        onRefreshTableBackups = { filter -> viewModel.loadTableBackups(filter) },
                        onCreateTableBackup = { name, activeFilter ->
                            viewModel.createTableBackup(name, activeFilter)
                        },
                        onRestoreLatestTableBackup = { filter ->
                            viewModel.restoreLatestTableBackup(filter)
                        },
                        onRestoreTableBackup = { backup -> viewModel.restoreTableBackup(backup) },
                        onExportEncryptedJson = { uri -> viewModel.exportBackupJson(uri, decrypt = false) },
                        onExportDecryptedJson = { uri -> viewModel.exportBackupJson(uri, decrypt = true) },
                        onExportPlainTextDump = { uri -> viewModel.exportPlainTextDump(uri) },
                        onImportEncryptedJson = { uri -> viewModel.importBackupJson(uri, isDecrypted = false) },
                        onImportDecryptedJson = { uri -> viewModel.importBackupJson(uri, isDecrypted = true) },
                        onExportConfigJson = { uri -> viewModel.exportConfigToUri(uri) },
                        onBack = { navController.popBackStack() }
                    )
                }

                composable(Routes.SETTINGS) {
                    SettingsScreen(
                        uiState = uiState,
                        onUnlockWithDevicePassword = { pwd ->
                            viewModel.unlockSettingsWithDevicePassword(pwd)
                        },
                        onClearUnlockError = { viewModel.clearSettingsAuthError() },
                        onSaveConfig = { cfg -> viewModel.updateSettings(cfg) },
                        onTestAws = { cfg, cb -> viewModel.testAwsConnection(cfg, cb) },
                        onReconfMemorable = { oldMem, newMem ->
                            viewModel.reconfigureMemorablePassword(oldMem, newMem) {}
                        },
                        onReconfDevice = { memPwd, newDev ->
                            viewModel.reconfigureDevicePassword(memPwd, newDev) {}
                        },
                        onConfigureDevicePassword = { newDev ->
                            viewModel.configureDevicePassword(newDev)
                        },
                        onBack = {
                            viewModel.lockSettings()
                            navController.popBackStack()
                        }
                    )
                }
            }
        }
    }

    uiState.passwordPrompt?.let { prompt ->
        UnlockPasswordDialog(
            prompt = prompt,
            onConfirm = { pwd -> viewModel.submitMemorablePassword(pwd) },
            onDismiss = { viewModel.dismissPasswordPrompt() }
        )
    }
}
