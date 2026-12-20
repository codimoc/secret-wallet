package uk.prismoid.secretwallet.crypto

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PasswordPolicyTest {

    @Test
    fun acceptsValidStrongPasswords() {
        assertTrue(PasswordPolicy.validate("Abcd123!").isValid)
        assertTrue(PasswordPolicy.validate("xy67Gh!8").isValid)
        assertTrue(PasswordPolicy.validate("MyStrong#Pass99").isValid)
    }

    @Test
    fun rejectsWeakPasswords() {
        assertFalse(PasswordPolicy.validate("Ab1!").isValid)         // too short
        assertFalse(PasswordPolicy.validate("abcd123!").isValid)     // no uppercase
        assertFalse(PasswordPolicy.validate("Abcdefg!").isValid)     // no digit
        assertFalse(PasswordPolicy.validate("Abcd1234").isValid)     // no special char
    }

    @Test
    fun generatedPasswordsAlwaysSatisfyPolicy() {
        repeat(25) {
            val generated = PasswordPolicy.generateStrongPassword(16)
            assertTrue("Generated '$generated' failed policy", PasswordPolicy.validate(generated).isValid)
        }
    }
}
