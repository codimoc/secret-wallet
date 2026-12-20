package uk.prismoid.secretwallet.crypto

import uk.prismoid.secretwallet.model.WalletConstants
import java.security.SecureRandom

/**
 * Matches secretwallet/utils/password_manager.py password strength policy:
 * - At least 8 characters
 * - At least 1 uppercase character
 * - At least 1 digit
 * - At least 1 special character
 */
object PasswordPolicy {

    data class ValidationResult(
        val isValid: Boolean,
        val errors: List<String>
    ) {
        val firstError: String? get() = errors.firstOrNull()
    }

    fun validate(password: String): ValidationResult {
        val errors = mutableListOf<String>()
        if (password.length < WalletConstants.PWD_MIN_LENGTH) {
            errors += "The minimum password length is ${WalletConstants.PWD_MIN_LENGTH}"
        }
        if (password.count { it.isUpperCase() } < WalletConstants.PWD_MIN_UPPER) {
            errors += "The minimum number of upper-case characters in password is ${WalletConstants.PWD_MIN_UPPER}"
        }
        if (password.count { it.isDigit() } < WalletConstants.PWD_MIN_NUMBERS) {
            errors += "The minimum number of numbers in password is ${WalletConstants.PWD_MIN_NUMBERS}"
        }
        if (password.count { !it.isLetterOrDigit() && !it.isWhitespace() } < WalletConstants.PWD_MIN_SPECIAL) {
            errors += "The minimum number of special characters in password is ${WalletConstants.PWD_MIN_SPECIAL}"
        }
        return ValidationResult(isValid = errors.isEmpty(), errors = errors)
    }

    private const val LOWER = "abcdefghijkmnopqrstuvwxyz"
    private const val UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    private const val DIGITS = "23456789"
    private const val SPECIAL = "!@#\$%^&*()-_=+?"
    private const val ALL = LOWER + UPPER + DIGITS + SPECIAL
    private val random = SecureRandom()

    /**
     * Generates a strong random password that satisfies the policy.
     */
    fun generateStrongPassword(length: Int = 16): String {
        val actualLength = length.coerceAtLeast(WalletConstants.PWD_MIN_LENGTH)
        val chars = CharArray(actualLength)
        chars[0] = LOWER[random.nextInt(LOWER.length)]
        chars[1] = UPPER[random.nextInt(UPPER.length)]
        chars[2] = DIGITS[random.nextInt(DIGITS.length)]
        chars[3] = SPECIAL[random.nextInt(SPECIAL.length)]
        for (i in 4 until actualLength) {
            chars[i] = ALL[random.nextInt(ALL.length)]
        }
        // Fisher-Yates shuffle
        for (i in chars.lastIndex downTo 1) {
            val j = random.nextInt(i + 1)
            val tmp = chars[i]
            chars[i] = chars[j]
            chars[j] = tmp
        }
        return String(chars)
    }
}
