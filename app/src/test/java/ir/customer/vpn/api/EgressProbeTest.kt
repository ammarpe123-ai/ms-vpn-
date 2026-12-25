package ir.customer.vpn.api

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class EgressProbeTest {
    @Test
    fun parseAcceptsMatchingNonceAndAddress() {
        val observation = EgressProbe.parse("""{"nonce":"abc123","observed_ip":"93.184.216.34"}""", "abc123")
        assertEquals(EgressObservation("abc123", "93.184.216.34"), observation)
    }

    @Test
    fun parseRejectsNonceMismatch() {
        assertNull(EgressProbe.parse("""{"nonce":"abc123","observed_ip":"93.184.216.34"}""", "other"))
    }

    @Test
    fun parseRejectsMalformedOrIncompleteBodies() {
        assertNull(EgressProbe.parse(null, "abc123"))
        assertNull(EgressProbe.parse("not json", "abc123"))
        assertNull(EgressProbe.parse("""{"nonce":"abc123"}""", "abc123"))
        assertNull(EgressProbe.parse("""{"nonce":"abc123","observed_ip":""}""", "abc123"))
        assertNull(EgressProbe.parse("""{"observed_ip":"93.184.216.34"}""", "abc123"))
    }

    @Test
    fun parseRejectsOversizedBodies() {
        val oversized = """{"nonce":"abc123","observed_ip":"93.184.216.34","pad":"${"a".repeat(600)}"}"""
        assertNull(EgressProbe.parse(oversized, "abc123"))
    }

    @Test
    fun nonceIsUrlSafeAndUnique() {
        val first = EgressProbe.newNonce()
        val second = EgressProbe.newNonce()
        assertTrue(first.length in 16..64)
        assertTrue(first.matches(Regex("[A-Za-z0-9_-]+")))
        assertNotEquals(first, second)
    }

    @Test
    fun egressPathTargetsTheDedicatedEndpoint() {
        assertEquals("/v1/connectivity/egress", EgressProbe.EGRESS_PATH)
    }
}
