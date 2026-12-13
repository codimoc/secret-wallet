package uk.prismoid.secretwallet.session

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import uk.prismoid.secretwallet.model.WalletConstants

/**
 * In-memory timed session for the memorable password (never persisted to disk).
 * Replaces the Linux background session daemon & shell password cache in secret-wallet.
 */
class SessionManager(
    private val clockMillis: () -> Long = { System.currentTimeMillis() }
) {
    data class SessionState(
        val isUnlocked: Boolean = false,
        val remainingSeconds: Int = 0
    )

    @Volatile
    private var memorablePassword: String? = null

    @Volatile
    private var lastActivityMillis: Long = 0L

    @Volatile
    private var timeoutSeconds: Int = WalletConstants.DEFAULT_SESSION_TIMEOUT

    private val _state = MutableStateFlow(SessionState())
    val state: StateFlow<SessionState> = _state.asStateFlow()

    @Synchronized
    fun setTimeoutSeconds(seconds: Int) {
        timeoutSeconds = seconds.coerceAtLeast(0)
        refreshStateLocked()
    }

    @Synchronized
    fun unlock(password: String) {
        memorablePassword = password
        lastActivityMillis = clockMillis()
        refreshStateLocked()
    }

    /**
     * Returns the cached memorable password if still within the timeout window,
     * sliding the timeout forward on access (matching Python Parameters.get_memorable_pwd).
     */
    @Synchronized
    fun getPassword(): String? {
        val current = memorablePassword ?: return null
        val elapsedMillis = clockMillis() - lastActivityMillis
        if (timeoutSeconds <= 0 || elapsedMillis >= timeoutSeconds * 1000L) {
            lockLocked()
            return null
        }
        lastActivityMillis = clockMillis()
        refreshStateLocked()
        return current
    }

    @Synchronized
    fun lock() {
        lockLocked()
    }

    /**
     * Periodic tick invoked by the UI/ViewModel to keep the countdown badge accurate
     * and eagerly purge expired passwords from memory.
     */
    @Synchronized
    fun tick() {
        refreshStateLocked()
    }

    private fun lockLocked() {
        memorablePassword = null
        lastActivityMillis = 0L
        _state.value = SessionState(isUnlocked = false, remainingSeconds = 0)
    }

    private fun refreshStateLocked() {
        val current = memorablePassword
        if (current == null || timeoutSeconds <= 0) {
            if (current != null && timeoutSeconds <= 0) {
                memorablePassword = null
                lastActivityMillis = 0L
            }
            _state.value = SessionState(isUnlocked = false, remainingSeconds = 0)
            return
        }
        val elapsedMillis = clockMillis() - lastActivityMillis
        val remainingMillis = (timeoutSeconds * 1000L) - elapsedMillis
        if (remainingMillis <= 0L) {
            lockLocked()
        } else {
            val remainingSec = ((remainingMillis + 999L) / 1000L).toInt()
            _state.value = SessionState(isUnlocked = true, remainingSeconds = remainingSec)
        }
    }
}
