package uk.prismoid.secretwallet.session

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SessionManagerTest {

    @Test
    fun slidesTimeoutOnAccessAndExpiresAfterTimeout() {
        var now = 1_000_000L
        val session = SessionManager(clockMillis = { now })
        session.setTimeoutSeconds(60)
        session.unlock("Memorable1!")

        assertTrue(session.state.value.isUnlocked)
        assertEquals(60, session.state.value.remainingSeconds)

        // Advance 40s and read -> slides window by another 60s
        now += 40_000L
        assertEquals("Memorable1!", session.getPassword())
        assertEquals(60, session.state.value.remainingSeconds)

        // Advance 59s -> still valid
        now += 59_000L
        session.tick()
        assertTrue(session.state.value.isUnlocked)
        assertEquals(1, session.state.value.remainingSeconds)

        // Advance 2 more seconds -> expired
        now += 2_000L
        assertNull(session.getPassword())
        assertFalse(session.state.value.isUnlocked)
    }

    @Test
    fun manualLockClearsPasswordImmediately() {
        val session = SessionManager()
        session.unlock("Memorable1!")
        assertTrue(session.state.value.isUnlocked)

        session.lock()
        assertFalse(session.state.value.isUnlocked)
        assertNull(session.getPassword())
    }
}
