package uk.prismoid.secretwallet.crypto

import uk.prismoid.secretwallet.model.WalletConstants
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

class InvalidTokenException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * 100% wire-compatible Kotlin port of secretwallet/utils/cryptutils.py:
 * - PBKDF2-HMAC-SHA256 (100,000 iterations, 32-byte key, ISO-8859-1 encoding)
 * - Fernet v0x80 (AES-128-CBC + PKCS7 padding + HMAC-SHA256 + URL-safe Base64 with padding)
 */
object CryptUtils {

    private const val PBKDF2_ITERATIONS = 100_000
    private const val KEY_LENGTH_BYTES = 32
    private const val FERNET_VERSION: Byte = 0x80.toByte()
    private const val IV_LENGTH = 16
    private const val HMAC_LENGTH = 32
    private const val MIN_TOKEN_BYTES = 1 + 8 + IV_LENGTH + 16 + HMAC_LENGTH // 73 bytes

    private val secureRandom = SecureRandom()
    private val urlEncoder = Base64.getUrlEncoder()
    private val urlDecoder = Base64.getUrlDecoder()

    /**
     * Produces the repeatable device salt key from [configPassword] and [preSalt].
     * Matches Python `encrypt_key(config_password)`.
     */
    fun encryptKey(
        configPassword: String,
        preSalt: ByteArray = WalletConstants.PRE_SALT.toByteArray(StandardCharsets.ISO_8859_1)
    ): String {
        val derived = pbkdf2HmacSha256(
            password = configPassword.toByteArray(StandardCharsets.ISO_8859_1),
            salt = preSalt,
            iterations = PBKDF2_ITERATIONS,
            dkLen = KEY_LENGTH_BYTES
        )
        return String(urlEncoder.encode(derived), StandardCharsets.ISO_8859_1)
    }

    /**
     * Verifies [configPassword] against a stored device [expectedSaltKey]
     * using constant-time comparison.
     */
    fun verifyDevicePassword(
        configPassword: String,
        expectedSaltKey: String,
        preSalt: ByteArray = WalletConstants.PRE_SALT.toByteArray(StandardCharsets.ISO_8859_1)
    ): Boolean {
        if (configPassword.isEmpty() || expectedSaltKey.isBlank()) return false
        val derived = encryptKey(configPassword, preSalt)
        return MessageDigest.isEqual(
            derived.toByteArray(StandardCharsets.ISO_8859_1),
            expectedSaltKey.toByteArray(StandardCharsets.ISO_8859_1)
        )
    }

    /**
     * Encrypts [secret] using [memPassword] and device [salt], returning a Python Fernet token string.
     * Matches Python `encrypt(secret, mem_pswd, salt)`.
     */
    fun encrypt(
        secret: String,
        memPassword: String,
        salt: String,
        timestampSeconds: Long = System.currentTimeMillis() / 1000L
    ): String {
        val keyBytes = deriveFernetKey(memPassword, salt)
        return fernetEncrypt(
            plaintext = secret.toByteArray(StandardCharsets.ISO_8859_1),
            fernetKey = keyBytes,
            timestampSeconds = timestampSeconds
        )
    }

    /**
     * Decrypts a Fernet token [encryptedSecret] using [memPassword] and device [salt].
     * Matches Python `decrypt(secret, mem_pswd, salt)`.
     * Throws [InvalidTokenException] if the password, device salt, or token is invalid.
     */
    fun decrypt(
        encryptedSecret: String,
        memPassword: String,
        salt: String
    ): String {
        val keyBytes = deriveFernetKey(memPassword, salt)
        val plaintext = fernetDecrypt(encryptedSecret, keyBytes)
        return String(plaintext, StandardCharsets.ISO_8859_1)
    }

    /**
     * Encrypts every value in [info] while leaving keys unencrypted.
     * Matches Python `encrypt_info(info, mem_pwd, salt)`.
     */
    fun encryptInfo(
        info: Map<String, String>,
        memPassword: String,
        salt: String
    ): Map<String, String> {
        if (info.isEmpty()) return emptyMap()
        val keyBytes = deriveFernetKey(memPassword, salt)
        val nowSeconds = System.currentTimeMillis() / 1000L
        return info.mapValues { (_, value) ->
            fernetEncrypt(
                plaintext = value.toByteArray(StandardCharsets.ISO_8859_1),
                fernetKey = keyBytes,
                timestampSeconds = nowSeconds
            )
        }
    }

    /**
     * Decrypts every value in [encryptedInfo] while leaving keys untouched.
     * Matches Python `decrypt_info(info, mem_pwd, salt)`.
     */
    fun decryptInfo(
        encryptedInfo: Map<String, String>,
        memPassword: String,
        salt: String
    ): Map<String, String> {
        if (encryptedInfo.isEmpty()) return emptyMap()
        val keyBytes = deriveFernetKey(memPassword, salt)
        return encryptedInfo.mapValues { (_, value) ->
            val plain = fernetDecrypt(value, keyBytes)
            String(plain, StandardCharsets.ISO_8859_1)
        }
    }

    /**
     * Derives the raw 32-byte Fernet key (16-byte signing key + 16-byte encryption key).
     */
    internal fun deriveFernetKey(memPassword: String, salt: String): ByteArray {
        return pbkdf2HmacSha256(
            password = memPassword.toByteArray(StandardCharsets.ISO_8859_1),
            salt = salt.toByteArray(StandardCharsets.ISO_8859_1),
            iterations = PBKDF2_ITERATIONS,
            dkLen = KEY_LENGTH_BYTES
        )
    }

    internal fun fernetEncrypt(
        plaintext: ByteArray,
        fernetKey: ByteArray,
        timestampSeconds: Long = System.currentTimeMillis() / 1000L,
        iv: ByteArray = ByteArray(IV_LENGTH).also { secureRandom.nextBytes(it) }
    ): String {
        require(fernetKey.size == 32) { "Fernet key must be 32 bytes" }
        require(iv.size == IV_LENGTH) { "IV must be 16 bytes" }

        val signingKey = fernetKey.copyOfRange(0, 16)
        val encryptionKey = fernetKey.copyOfRange(16, 32)

        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(encryptionKey, "AES"), IvParameterSpec(iv))
        val ciphertext = cipher.doFinal(plaintext)

        val basicPartsSize = 1 + 8 + IV_LENGTH + ciphertext.size
        val payload = ByteBuffer.allocate(basicPartsSize + HMAC_LENGTH)
        payload.put(FERNET_VERSION)
        payload.putLong(timestampSeconds)
        payload.put(iv)
        payload.put(ciphertext)

        val basicParts = payload.array().copyOfRange(0, basicPartsSize)
        val hmac = hmacSha256(signingKey, basicParts)
        payload.put(hmac)

        return String(urlEncoder.encode(payload.array()), StandardCharsets.ISO_8859_1)
    }

    internal fun fernetDecrypt(token: String, fernetKey: ByteArray): ByteArray {
        require(fernetKey.size == 32) { "Fernet key must be 32 bytes" }
        val decoded = try {
            urlDecoder.decode(token.toByteArray(StandardCharsets.ISO_8859_1))
        } catch (e: IllegalArgumentException) {
            throw InvalidTokenException("Token is not valid URL-safe Base64", e)
        }

        if (decoded.size < MIN_TOKEN_BYTES) {
            throw InvalidTokenException("Token is too short")
        }
        if (decoded[0] != FERNET_VERSION) {
            throw InvalidTokenException("Unsupported Fernet token version")
        }

        val signingKey = fernetKey.copyOfRange(0, 16)
        val encryptionKey = fernetKey.copyOfRange(16, 32)

        val basicPartsSize = decoded.size - HMAC_LENGTH
        val basicParts = decoded.copyOfRange(0, basicPartsSize)
        val providedHmac = decoded.copyOfRange(basicPartsSize, decoded.size)
        val computedHmac = hmacSha256(signingKey, basicParts)

        if (!MessageDigest.isEqual(providedHmac, computedHmac)) {
            throw InvalidTokenException("InvalidToken: HMAC verification failed (wrong password or device key)")
        }

        val iv = decoded.copyOfRange(9, 9 + IV_LENGTH)
        val ciphertext = decoded.copyOfRange(9 + IV_LENGTH, basicPartsSize)
        if (ciphertext.isEmpty() || ciphertext.size % 16 != 0) {
            throw InvalidTokenException("Invalid ciphertext block alignment")
        }

        return try {
            val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(encryptionKey, "AES"), IvParameterSpec(iv))
            cipher.doFinal(ciphertext)
        } catch (e: Exception) {
            throw InvalidTokenException("InvalidToken: AES decryption failed", e)
        }
    }

    /**
     * RFC 2898 PBKDF2-HMAC-SHA256 accepting raw password bytes directly so ISO-8859-1
     * encoding matches Python's `password.encode('latin1')` byte-for-byte for all Latin-1 chars.
     */
    internal fun pbkdf2HmacSha256(
        password: ByteArray,
        salt: ByteArray,
        iterations: Int,
        dkLen: Int
    ): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        val keySpec = SecretKeySpec(if (password.isEmpty()) ByteArray(1) else password, "HmacSHA256")
        // Note: JCA SecretKeySpec forbids zero-length key; RFC 2104 pads empty key with zeros,
        // which is identical to a single 0x00 byte since HMAC pads keys < blockSize (64 bytes) with 0x00.
        mac.init(keySpec)

        val hLen = mac.macLength
        val blockCount = (dkLen + hLen - 1) / hLen
        val output = ByteArray(blockCount * hLen)

        val intBlock = ByteArray(4)
        var outOffset = 0

        for (blockIndex in 1..blockCount) {
            intBlock[0] = (blockIndex ushr 24).toByte()
            intBlock[1] = (blockIndex ushr 16).toByte()
            intBlock[2] = (blockIndex ushr 8).toByte()
            intBlock[3] = blockIndex.toByte()

            mac.update(salt)
            mac.update(intBlock)
            var u = mac.doFinal()
            val t = u.copyOf()

            for (i in 1 until iterations) {
                u = mac.doFinal(u)
                for (j in t.indices) {
                    t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
                }
            }

            System.arraycopy(t, 0, output, outOffset, hLen)
            outOffset += hLen
        }

        return output.copyOf(dkLen)
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }
}
