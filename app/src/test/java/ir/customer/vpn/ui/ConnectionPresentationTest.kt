package ir.customer.vpn.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectionPresentationTest {
    @Test
    fun startedStateIsPresentedAsConnected() {
        val result = ConnectionPresentationMapper.map("started", "تونل فعال است.")
        assertEquals(ConnectionTone.CONNECTED, result.tone)
        assertTrue(result.isConnected)
        assertTrue(result.canDisconnect)
        assertEquals("تونل فعال است.", result.subtitle)
    }

    @Test
    fun connectingStateIsPresentedAsWorking() {
        val result = ConnectionPresentationMapper.map("connecting", "در حال راه‌اندازی")
        assertEquals(ConnectionTone.WORKING, result.tone)
        assertTrue(result.isWorking)
        assertTrue(result.canDisconnect)
    }

    @Test
    fun failedAndExpiredStatesAreNotPresentedAsConnected() {
        listOf("failed", "trial_expired", "session_unverified").forEach { state ->
            val result = ConnectionPresentationMapper.map(state, "خطا")
            assertEquals(state, ConnectionTone.FAILED, result.tone)
            assertFalse(result.isConnected)
            assertFalse(result.canDisconnect)
        }
    }

    @Test
    fun idleStateUsesDefaultPersianMessageWhenServiceMessageIsBlank() {
        val result = ConnectionPresentationMapper.map("idle", "")
        assertEquals(ConnectionTone.IDLE, result.tone)
        assertTrue(result.subtitle.isNotBlank())
        assertEquals("اتصال به سرور", result.primaryActionLabel)
    }
}
