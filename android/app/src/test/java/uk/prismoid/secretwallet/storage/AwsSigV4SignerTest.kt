package uk.prismoid.secretwallet.storage

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import uk.prismoid.secretwallet.model.AwsCredentials
import uk.prismoid.secretwallet.model.Secret
import java.nio.charset.StandardCharsets
import java.time.Instant

class AwsSigV4SignerTest {

    @Test
    fun derivesOfficialAwsSigV4SigningKeyTestVector() {
        // Official AWS SigV4 documentation test vector
        val key = AwsSigV4Signer.deriveSigningKey(
            secretAccessKey = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            dateStamp = "20120215",
            region = "us-east-1",
            service = "iam"
        )
        val hex = key.joinToString("") { "%02x".format(it) }
        assertEquals(
            "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d",
            hex
        )
    }

    @Test
    fun producesValidAuthorizationHeaderForDynamoDb() {
        val payload = """{"TableName":"access_secrets"}""".toByteArray(StandardCharsets.UTF_8)
        val signed = AwsSigV4Signer.signRequest(
            method = "POST",
            host = "dynamodb.eu-west-1.amazonaws.com",
            service = "dynamodb",
            region = "eu-west-1",
            accessKeyId = "AKIAIOSFODNN7EXAMPLE",
            secretAccessKey = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            extraHeaders = mapOf(
                "Content-Type" to "application/x-amz-json-1.0",
                "X-Amz-Target" to "DynamoDB_20120810.Scan"
            ),
            payload = payload,
            instant = Instant.parse("2025-01-15T12:00:00Z")
        )

        val auth = signed.headers["Authorization"].orEmpty()
        assertTrue(auth.startsWith("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20250115/eu-west-1/dynamodb/aws4_request, "))
        assertTrue(auth.contains("SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature="))
        assertEquals("20250115T120000Z", signed.headers["X-Amz-Date"])
    }

    @Test
    fun encodesAndDecodesDynamoItemRoundTrip() {
        val table = AwsDynamoTable("access_secrets", AwsCredentials("k", "s", "eu-west-1"))
        val secret = Secret(
            domain = "energy",
            access = "smart energy",
            userId = "enc-uid",
            password = "enc-pwd",
            info = mapOf("gas account" to "enc-g", "hotline" to "enc-h"),
            timestamp = "2026-01-01T10:00:00"
        )
        val item = table.encodeSecretToDynamoItem(secret)
        val decoded = table.decodeDynamoItemToSecret(item)
        assertEquals(secret, decoded)
    }
}
