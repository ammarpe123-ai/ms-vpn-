package ir.customer.vpn.tunnel

import ir.customer.vpn.api.EgressObservation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class EgressVerifierTest {
    private val nonce = "probe-nonce-1"

    private fun assess(
        tunnelUp: Boolean = true,
        observed: EgressObservation? = EgressObservation(nonce, "93.184.216.34"),
        direct: String? = "8.8.4.4",
    ) = EgressVerifier.assess(tunnelUp, nonce, observed, direct)

    @Test
    fun verifiedOnlyForDifferentPublicAddresses() {
        val result = assess()
        assertTrue(result.verified)
        assertEquals(EgressVerdict.VERIFIED, result.verdict)
        assertNull(result.reason)
    }

    @Test
    fun tunnelDownIsNeverVerified() {
        val result = assess(tunnelUp = false)
        assertFalse(result.verified)
        assertEquals(EgressReason.TUNNEL_DOWN, result.reason)
    }

    @Test
    fun missingObservationIsNotVerified() {
        val result = assess(observed = null)
        assertFalse(result.verified)
        assertEquals(EgressReason.PROBE_FAILED, result.reason)
    }

    @Test
    fun mismatchedNonceIsNotVerified() {
        val result = assess(observed = EgressObservation("other-nonce", "93.184.216.34"))
        assertFalse(result.verified)
        assertEquals(EgressReason.NONCE_MISMATCH, result.reason)
    }

    @Test
    fun missingDirectBaselineIsNotVerified() {
        val result = assess(direct = null)
        assertFalse(result.verified)
        assertEquals(EgressReason.NO_DIRECT_BASELINE, result.reason)
        assertEquals(EgressReason.NO_DIRECT_BASELINE, assess(direct = "  ").reason)
    }

    @Test
    fun identicalAddressMeansTheProbeDidNotChangeEgress() {
        val result = assess(observed = EgressObservation(nonce, "93.184.216.34"), direct = "93.184.216.34")
        assertFalse(result.verified)
        assertEquals(EgressReason.SAME_EGRESS_IP, result.reason)
    }

    @Test
    fun nonPublicOrMalformedAddressesFailClosed() {
        listOf(
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "198.51.100.7",
            "203.0.113.5",
            "2001:db8::1",
            "2001:0000::1",
            "2001:0001::1",
            "2001:2::1",
            "2001:20::1",
            "2002::1",
            "3fff::1",
            "::::",
            ":::1",
            "1:2:3",
            "gggg::1",
            "2001:db8",
            "2001:4860:zzzz::1",
            "1:2:3:4:5:6:7:8:9",
            "fe80::1",
            "fd00::1",
            "::1",
            "010.0.0.1",
            "93.184.216.999",
            "93.184.216",
            "not-an-ip",
            "",
        ).forEach { address ->
            assertFalse("$address must not be a public address", EgressVerifier.isPublicAddress(address))
        }
    }

    @Test
    fun invalidObservedAddressIsNotVerified() {
        val result = assess(observed = EgressObservation(nonce, "10.1.2.3"))
        assertFalse(result.verified)
        assertEquals(EgressReason.INVALID_ADDRESS, result.reason)
    }

    @Test
    fun invalidDirectAddressIsNotVerified() {
        val result = assess(direct = "192.168.0.10")
        assertFalse(result.verified)
        assertEquals(EgressReason.INVALID_ADDRESS, result.reason)
    }

    @Test
    fun mixedAddressFamiliesAreNotComparable() {
        val result = assess(
            observed = EgressObservation(nonce, "93.184.216.34"),
            direct = "2606:4700:4700::1111",
        )
        assertFalse(result.verified)
        assertEquals(EgressReason.ADDRESS_FAMILY_MISMATCH, result.reason)
    }

    @Test
    fun equivalentIpv6SpellingsAreRecognizedAsTheSameAddress() {
        val result = assess(
            observed = EgressObservation(nonce, "2606:4700:4700:0000:0000:0000:0000:1111"),
            direct = "2606:4700:4700::1111",
        )
        assertFalse(result.verified)
        assertEquals(EgressReason.SAME_EGRESS_IP, result.reason)
    }

    @Test
    fun distinctPublicIpv6AddressesAreVerified() {
        val result = assess(
            observed = EgressObservation(nonce, "2606:4700:4700::1111"),
            direct = "2606:4700:4700::1001",
        )
        assertTrue(result.verified)
    }

    @Test
    fun ipv4SpecialPurposeRangesAreNarrowAndKnownAnycastExceptionsRemainAllowed() {
        listOf(
            "192.0.0.1",
            "192.0.0.8",
            "192.0.2.1",
            "192.88.99.1",
        ).forEach { address ->
            assertFalse("$address is special-purpose", EgressVerifier.isPublicAddress(address))
        }
        listOf(
            "192.0.0.9",
            "192.0.0.10",
            "192.0.1.1",
            "192.1.1.1",
            "192.2.1.1",
        ).forEach { address ->
            assertTrue("$address must not be rejected by an oversized reserved range", EgressVerifier.isPublicAddress(address))
        }
    }

    @Test
    fun publicAddressRecognitionAcceptsRoutableLiterals() {
        listOf("8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "2a00:1450:4001::1")
            .forEach { address ->
                assertTrue("$address must be accepted", EgressVerifier.isPublicAddress(address))
            }
    }
}
