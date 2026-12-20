package uk.prismoid.secretwallet.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class CryptUtilsTest {

    @Test
    fun encryptKeyMatchesPythonCliOutputExactly() {
        assertEquals(
            "9zQEycXk57SAMlLzYNW7ylnKvtBtNgXjKxM9nucpSog=",
            CryptUtils.encryptKey("passwd")
        )
        assertEquals(
            "hJN_Dc7m_XE1mEhxBmBbpKMZIZHRkx8L472PSCTZHmc=",
            CryptUtils.encryptKey("TestCfg1!")
        )
        // Verifies Latin-1 (ISO-8859-1) byte compatibility with Python password.encode("latin1")
        assertEquals(
            "0qlpjJpoB6A7s87kjTg3z8rIPPcPg0yrTqIspF9E-24=",
            CryptUtils.encryptKey("Caf\u00e91!aB")
        )
    }

    @Test
    fun decryptsTokensGeneratedByPythonCli() {
        val k2 = "hJN_Dc7m_XE1mEhxBmBbpKMZIZHRkx8L472PSCTZHmc="
        val k3 = "0qlpjJpoB6A7s87kjTg3z8rIPPcPg0yrTqIspF9E-24="

        val pyTokenHello =
            "gAAAAABrHaERzEHdYQzOh12igt_S-RRn-PmDPH6uyamqERYb_YKxGv6wW9fw7x3HZHWRtFweNqhDkiPkvbEFpxBuZsYmzGU1UA=="
        val pyTokenEmpty =
            "gAAAAABrHaEReej9HAn5ij8ybQKxrJltdxlMl2fYcqIOmEBf9GaQJsebnKZmrXmEVYS4U0mZ-RrujmvZmwCbAdIO6RM8HbBqTw=="
        val pyTokenLatin1 =
            "gAAAAABrHaER9lzLDYYQPiWFr-2fXNrhZXJWoTcjKgPZZ_XdF0ptJlYGqoE0YXMujt-FFiJ-D662Ofi78PjxT5z-yizdSwvm8A=="

        assertEquals("hello-secret", CryptUtils.decrypt(pyTokenHello, "MemPwd1!", k2))
        assertEquals("", CryptUtils.decrypt(pyTokenEmpty, "MemPwd1!", k2))
        assertEquals("Price \u00a3100 \u00e9", CryptUtils.decrypt(pyTokenLatin1, "Caf\u00e91!aB", k3))
    }

    @Test
    fun encryptDecryptRoundTripAndFreshIv() {
        val salt = CryptUtils.encryptKey("DeviceCfg9!")
        val c1 = CryptUtils.encrypt("xy67Gh!8", "Memorable1!", salt)
        val c2 = CryptUtils.encrypt("xy67Gh!8", "Memorable1!", salt)

        assertNotEquals(c1, c2)
        assertEquals("xy67Gh!8", CryptUtils.decrypt(c1, "Memorable1!", salt))
        assertEquals("xy67Gh!8", CryptUtils.decrypt(c2, "Memorable1!", salt))
    }

    @Test
    fun encryptDecryptInfoMap() {
        val salt = CryptUtils.encryptKey("DeviceCfg9!")
        val info = mapOf(
            "gas account" to "G15003798",
            "electricity account" to "E15003799",
            "hotline" to "0800 123456"
        )
        val encrypted = CryptUtils.encryptInfo(info, "Memorable1!", salt)
        assertEquals(info.keys, encrypted.keys)
        assertNotEquals("G15003798", encrypted["gas account"])

        val decrypted = CryptUtils.decryptInfo(encrypted, "Memorable1!", salt)
        assertEquals(info, decrypted)
    }

    @Test
    fun wrongPasswordOrTamperedTokenThrowsInvalidToken() {
        val salt = CryptUtils.encryptKey("DeviceCfg9!")
        val token = CryptUtils.encrypt("top-secret", "RightPwd1!", salt)

        assertThrows(InvalidTokenException::class.java) {
            CryptUtils.decrypt(token, "WrongPwd1!", salt)
        }
        assertThrows(InvalidTokenException::class.java) {
            CryptUtils.decrypt(token, "RightPwd1!", CryptUtils.encryptKey("OtherDevice1!"))
        }
        val tampered = token.dropLast(4) + "AAAA"
        assertThrows(InvalidTokenException::class.java) {
            CryptUtils.decrypt(tampered, "RightPwd1!", salt)
        }
    }

    @Test
    fun verifyDevicePasswordMatchesStoredSaltKey() {
        val salt = CryptUtils.encryptKey("DeviceCfg9!")

        assertTrue(CryptUtils.verifyDevicePassword("DeviceCfg9!", salt))
        assertFalse(CryptUtils.verifyDevicePassword("WrongDevice9!", salt))
        assertFalse(CryptUtils.verifyDevicePassword("", salt))
        assertFalse(CryptUtils.verifyDevicePassword("DeviceCfg9!", ""))
    }
}
