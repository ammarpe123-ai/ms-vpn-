package ir.customer.vpn.tunnel

import org.junit.Assert.assertEquals
import org.junit.Test

class VpnStatusGuardTest {
    @Test
    fun downgradesVerificationClaimWithoutDeviceEgressVerification() {
        assertEquals(
            VpnStatusMapper.WIRE_TUNNEL_ESTABLISHED,
            VpnStatusGuard.publishableState(
                VpnStatusMapper.WIRE_TRAFFIC_VERIFIED,
                VpnStatusMapper.WIRE_TRAFFIC_VERIFIED,
                deviceEgressVerified = false,
            )
        )
    }

    @Test
    fun downgradesVerificationClaimWithoutMatchingCode() {
        assertEquals(
            VpnStatusMapper.WIRE_TUNNEL_ESTABLISHED,
            VpnStatusGuard.publishableState(
                VpnStatusMapper.WIRE_TRAFFIC_VERIFIED,
                VpnStatusMapper.WIRE_TUNNEL_ESTABLISHED,
                deviceEgressVerified = true,
            )
        )
    }

    @Test
    fun allowsVerificationOnlyWithBothEvidenceSignals() {
        assertEquals(
            VpnStatusMapper.WIRE_TRAFFIC_VERIFIED,
            VpnStatusGuard.publishableState(
                VpnStatusMapper.WIRE_TRAFFIC_VERIFIED,
                VpnStatusMapper.WIRE_TRAFFIC_VERIFIED,
                deviceEgressVerified = true,
            )
        )
    }

    @Test
    fun leavesOtherStatesUntouched() {
        assertEquals(
            VpnStatusMapper.WIRE_TUNNEL_ESTABLISHED,
            VpnStatusGuard.publishableState(
                VpnStatusMapper.WIRE_TUNNEL_ESTABLISHED,
                VpnStatusMapper.WIRE_API_REACHABLE,
                deviceEgressVerified = false,
            )
        )
        assertEquals(
            VpnStatusMapper.WIRE_FAILED,
            VpnStatusGuard.publishableState(
                VpnStatusMapper.WIRE_FAILED,
                VpnFailureCode.INVALID_CONFIG.state,
                deviceEgressVerified = false,
            )
        )
    }
}
