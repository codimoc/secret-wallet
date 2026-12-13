package uk.prismoid.secretwallet.storage

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.TreeMap
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Pure-Kotlin AWS Signature Version 4 (AWS4-HMAC-SHA256) request signer.
 * Used to sign DynamoDB JSON API calls without requiring heavy AWS SDK artifacts.
 */
object AwsSigV4Signer {

    private val AMZ_DATE_FORMATTER = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'")
        .withZone(ZoneOffset.UTC)
    private val DATE_STAMP_FORMATTER = DateTimeFormatter.ofPattern("yyyyMMdd")
        .withZone(ZoneOffset.UTC)

    data class SignedHeaders(
        val headers: Map<String, String>
    )

    fun signRequest(
        method: String,
        host: String,
        canonicalUri: String = "/",
        canonicalQueryString: String = "",
        service: String = "dynamodb",
        region: String,
        accessKeyId: String,
        secretAccessKey: String,
        extraHeaders: Map<String, String>,
        payload: ByteArray,
        instant: Instant = Instant.now()
    ): SignedHeaders {
        val amzDate = AMZ_DATE_FORMATTER.format(instant)
        val dateStamp = DATE_STAMP_FORMATTER.format(instant)
        val payloadHash = sha256Hex(payload)

        val headersToSign = TreeMap<String, String>(String.CASE_INSENSITIVE_ORDER)
        for ((k, v) in extraHeaders) {
            headersToSign[k.lowercase()] = v.trim()
        }
        headersToSign["host"] = host
        headersToSign["x-amz-date"] = amzDate

        val canonicalHeadersBuilder = StringBuilder()
        val signedHeaderNames = mutableListOf<String>()
        for ((k, v) in headersToSign) {
            val lowerKey = k.lowercase()
            val normalizedValue = v.trim().replace(Regex("\\s+"), " ")
            canonicalHeadersBuilder.append(lowerKey).append(':').append(normalizedValue).append('\n')
            signedHeaderNames += lowerKey
        }
        val signedHeadersStr = signedHeaderNames.joinToString(";")

        val canonicalRequest = buildString {
            append(method.uppercase()).append('\n')
            append(canonicalUri).append('\n')
            append(canonicalQueryString).append('\n')
            append(canonicalHeadersBuilder)
            append('\n')
            append(signedHeadersStr).append('\n')
            append(payloadHash)
        }

        val credentialScope = "$dateStamp/$region/$service/aws4_request"
        val stringToSign = buildString {
            append("AWS4-HMAC-SHA256\n")
            append(amzDate).append('\n')
            append(credentialScope).append('\n')
            append(sha256Hex(canonicalRequest.toByteArray(StandardCharsets.UTF_8)))
        }

        val signingKey = deriveSigningKey(secretAccessKey, dateStamp, region, service)
        val signature = hmacSha256(signingKey, stringToSign.toByteArray(StandardCharsets.UTF_8)).toHex()

        val authorizationHeader =
            "AWS4-HMAC-SHA256 Credential=$accessKeyId/$credentialScope, SignedHeaders=$signedHeadersStr, Signature=$signature"

        val finalHeaders = LinkedHashMap<String, String>()
        finalHeaders.putAll(extraHeaders)
        finalHeaders["Host"] = host
        finalHeaders["X-Amz-Date"] = amzDate
        finalHeaders["Authorization"] = authorizationHeader
        return SignedHeaders(finalHeaders)
    }

    internal fun deriveSigningKey(
        secretAccessKey: String,
        dateStamp: String,
        region: String,
        service: String
    ): ByteArray {
        val kSecret = ("AWS4$secretAccessKey").toByteArray(StandardCharsets.UTF_8)
        val kDate = hmacSha256(kSecret, dateStamp.toByteArray(StandardCharsets.UTF_8))
        val kRegion = hmacSha256(kDate, region.toByteArray(StandardCharsets.UTF_8))
        val kService = hmacSha256(kRegion, service.toByteArray(StandardCharsets.UTF_8))
        return hmacSha256(kService, "aws4_request".toByteArray(StandardCharsets.UTF_8))
    }

    internal fun sha256Hex(data: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(data)
        return digest.toHex()
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun ByteArray.toHex(): String {
        val hexChars = CharArray(size * 2)
        val digits = "0123456789abcdef"
        for (i in indices) {
            val v = this[i].toInt() and 0xFF
            hexChars[i * 2] = digits[v ushr 4]
            hexChars[i * 2 + 1] = digits[v and 0x0F]
        }
        return String(hexChars)
    }
}
