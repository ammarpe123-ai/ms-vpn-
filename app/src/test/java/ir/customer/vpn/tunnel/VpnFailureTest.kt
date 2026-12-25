package ir.customer.vpn.tunnel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnFailureTest {
    @Test
    fun mapsEachFailureClassToADistinctState() {
        val states = VpnFailureCode.values().map { it.state }
        assertEquals(states.size, states.toSet().size)
        assertEquals("permission_denied", VpnFailureCode.PERMISSION_DENIED.state)
        assertEquals("invalid_config", VpnFailureCode.INVALID_CONFIG.state)
        assertEquals("core_start_failed", VpnFailureCode.CORE_START_FAILED.state)
        assertEquals("tun_failed", VpnFailureCode.TUN_ESTABLISH_FAILED.state)
        assertEquals("startup_timeout", VpnFailureCode.STARTUP_TIMEOUT.state)
        assertEquals("network_error", VpnFailureCode.NETWORK_UNAVAILABLE.state)
    }

    @Test
    fun sanitizeRemovesCredentialsUrlsAddressesAndIdentifiers() {
        val raw = "vless://11111111-1111-4111-8111-111111111111@edge.example:443 " +
            "dial tcp 203.0.113.9:443 failed token=ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"
        val clean = VpnFailures.sanitize(raw)
        assertFalse(clean.contains("11111111-1111-4111-8111-111111111111"))
        assertFalse(clean.contains("vless://"))
        assertFalse(clean.contains("203.0.113.9"))
        assertFalse(clean.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"))
        assertTrue(clean.contains("dial tcp"))
    }

    @Test
    fun sanitizeRedactsShortNamedSecretsAndBearerCredentials() {
        val raw = "password=hunter2 api_key:abc123 Bearer eyJhbGciOiJIUzI1NiJ9"
        val clean = VpnFailures.sanitize(raw)
        assertFalse(clean.contains("hunter2"))
        assertFalse(clean.contains("abc123"))
        assertFalse(clean.contains("eyJhbGciOiJIUzI1NiJ9"))
        assertTrue(clean.contains("password=<redacted>"))
        assertTrue(clean.contains("api_key=<redacted>"))
        assertTrue(clean.contains("Bearer <redacted>"))
    }

    @Test
    fun sanitizeTreatsNegativeLengthAsEmptyOutput() {
        assertEquals("", VpnFailures.sanitize("sensitive", maxLength = -1))
    }

    @Test
    fun sanitizeTruncatesAndHandlesBlankInput() {
        assertEquals("", VpnFailures.sanitize(null))
        assertEquals("", VpnFailures.sanitize("   "))
        assertEquals(20, VpnFailures.sanitize("ab ".repeat(100), maxLength = 20).length)
    }

    @Test
    fun messagesStayUserFacingWithoutEngineDetailsWhenAbsent() {
        assertEquals(
            VpnFailures.message(VpnFailureCode.TUN_ESTABLISH_FAILED),
            VpnFailures.message(VpnFailureCode.TUN_ESTABLISH_FAILED, null)
        )
        val withDetail = VpnFailures.message(VpnFailureCode.INVALID_CONFIG, "decode public_key")
        assertTrue(withDetail.contains("decode public_key"))
        assertTrue(VpnFailures.message(VpnFailureCode.STARTUP_TIMEOUT).isNotBlank())
    }

    @Test
    fun classifiesEngineMessagesIntoNetworkFailures() {
        assertEquals(
            VpnFailureCode.NETWORK_UNAVAILABLE,
            EngineMessageClassifier.classify("outbound/vless[proxy]: dial tcp: i/o timeout")
        )
        assertEquals(
            VpnFailureCode.NETWORK_UNAVAILABLE,
            EngineMessageClassifier.classify("websocket: bad handshake")
        )
        assertEquals(
            VpnFailureCode.NETWORK_UNAVAILABLE,
            EngineMessageClassifier.classify("connection refused")
        )
        assertNull(EngineMessageClassifier.classify("sing-box started"))
        assertNull(EngineMessageClassifier.classify(null))
    }

    @Test
    fun connectionIsReportedOnlyAfterCoreAndTun() {
        val gate = ConnectionGate()
        assertFalse(gate.isConnected)

        gate.onCoreStarted()
        assertFalse("core start alone must not report connected", gate.isConnected)

        gate.reset()
        gate.onTunEstablished()
        assertFalse("TUN alone must not report connected", gate.isConnected)

        gate.onCoreStarted()
        assertTrue(gate.isConnected)

        gate.reset()
        assertFalse(gate.isConnected)
    }
}
