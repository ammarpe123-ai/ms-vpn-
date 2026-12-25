package ir.customer.vpn.tunnel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnConnectionStateTest {
    @Test
    fun tunnelEstablishedIsNeverReportedAsTrafficVerified() {
        for (wire in listOf("tunnel_established", "connected", "TUNNEL_ESTABLISHED")) {
            val status = VpnStatusMapper.fromBroadcast(wire, wire, "tunnel up")
            assertEquals(wire, VpnConnectionState.TUNNEL_ESTABLISHED, status.state)
            assertFalse("$wire must not claim verified traffic", status.trafficVerified)
            assertTrue(status.isTunnelUp)
        }
    }

    @Test
    fun networkWarningWhileTunnelIsUpKeepsTunnelEstablished() {
        val status = VpnStatusMapper.fromBroadcast(
            VpnStatusMapper.WIRE_TUNNEL_ESTABLISHED,
            VpnFailureCode.NETWORK_UNAVAILABLE.state,
            "handshake may have failed"
        )
        assertEquals(VpnConnectionState.TUNNEL_ESTABLISHED, status.state)
        assertEquals(VpnFailureCode.NETWORK_UNAVAILABLE.state, status.code)
        assertFalse(status.trafficVerified)
    }

    @Test
    fun apiReachableStaysTunnelEstablishedAndNeverVerified() {
        val reachable = VpnStatusMapper.fromBroadcast(
            VpnStatusMapper.WIRE_TUNNEL_ESTABLISHED,
            VpnStatusMapper.WIRE_API_REACHABLE,
            "api round trip completed"
        )
        assertEquals(VpnConnectionState.TUNNEL_ESTABLISHED, reachable.state)
        assertTrue(reachable.isTunnelUp)
        assertTrue(reachable.apiReachable)
        assertFalse(reachable.trafficVerified)

        val unreachable = VpnStatusMapper.fromBroadcast(
            VpnStatusMapper.WIRE_TUNNEL_ESTABLISHED,
            VpnStatusMapper.WIRE_API_UNREACHABLE,
            "api probe failed"
        )
        assertEquals(VpnConnectionState.TUNNEL_ESTABLISHED, unreachable.state)
        assertTrue(unreachable.isTunnelUp)
        assertFalse(unreachable.apiReachable)
        assertFalse(unreachable.trafficVerified)
    }

    @Test
    fun apiReachableRequiresTunnelEstablishedState() {
        // A probe code without a live tunnel state is not reachable evidence.
        assertFalse(
            VpnStatus(VpnConnectionState.FAILED, code = VpnStatusMapper.WIRE_API_REACHABLE).apiReachable
        )
        assertFalse(
            VpnStatus(VpnConnectionState.DISCONNECTED, code = VpnStatusMapper.WIRE_API_REACHABLE).apiReachable
        )
    }

    @Test
    fun trafficVerificationRequiresBothStateAndCode() {
        assertEquals(
            VpnConnectionState.TRAFFIC_VERIFIED,
            VpnStatusMapper.fromBroadcast(
                VpnStatusMapper.WIRE_TRAFFIC_VERIFIED,
                VpnStatusMapper.WIRE_TRAFFIC_VERIFIED,
                "probe succeeded"
            ).state
        )
        assertEquals(
            "an unqualified verification claim must stay at tunnel-established",
            VpnConnectionState.TUNNEL_ESTABLISHED,
            VpnStatusMapper.fromBroadcast(
                VpnStatusMapper.WIRE_TRAFFIC_VERIFIED,
                "",
                "probe succeeded"
            ).state
        )
        assertEquals(
            VpnConnectionState.TUNNEL_ESTABLISHED,
            VpnStatusMapper.fromBroadcast(
                VpnStatusMapper.WIRE_TRAFFIC_VERIFIED,
                VpnStatusMapper.WIRE_TUNNEL_ESTABLISHED,
                "mismatched code"
            ).state
        )
    }

    @Test
    fun everyFailureCodeMapsToFailed() {
        for (code in VpnFailureCode.values()) {
            val status = VpnStatusMapper.fromBroadcast(code.state, code.state, "boom")
            assertEquals(code.name, VpnConnectionState.FAILED, status.state)
            assertEquals(code.state, status.code)
            assertFalse(status.isTunnelUp)
        }
    }

    @Test
    fun failureStateCarriesTheReasonInCode() {
        val status = VpnStatusMapper.fromBroadcast(
            VpnStatusMapper.WIRE_FAILED,
            VpnFailureCode.PERMISSION_DENIED.state,
            "no consent"
        )
        assertEquals(VpnConnectionState.FAILED, status.state)
        assertEquals(VpnFailureCode.PERMISSION_DENIED.state, status.code)
    }

    @Test
    fun lifecycleStatesMapToTheCanonicalModel() {
        assertEquals(
            VpnConnectionState.CONNECTING,
            VpnStatusMapper.fromBroadcast(VpnStatusMapper.WIRE_CONNECTING, null, null).state
        )
        assertEquals(
            VpnConnectionState.DISCONNECTED,
            VpnStatusMapper.fromBroadcast(VpnStatusMapper.WIRE_DISCONNECTED, null, null).state
        )
        assertEquals(
            VpnConnectionState.DISCONNECTED,
            VpnStatusMapper.fromBroadcast(VpnStatusMapper.WIRE_TRIAL_EXPIRED, null, null).state
        )
        assertEquals(
            VpnConnectionState.FAILED,
            VpnStatusMapper.fromBroadcast(VpnStatusMapper.WIRE_SESSION_UNVERIFIED, null, null).state
        )
        assertEquals(
            VpnConnectionState.DISCONNECTED,
            VpnStatusMapper.fromBroadcast(null, null, null).state
        )
        assertEquals(
            VpnConnectionState.FAILED,
            VpnStatusMapper.fromBroadcast("unknown_state", null, null).state
        )
    }

    @Test
    fun onlyTunnelUpStatesReportTunnelUp() {
        assertFalse(VpnStatus(VpnConnectionState.DISCONNECTED).isTunnelUp)
        assertFalse(VpnStatus(VpnConnectionState.CONNECTING).isTunnelUp)
        assertFalse(VpnStatus(VpnConnectionState.FAILED).isTunnelUp)
        assertTrue(VpnStatus(VpnConnectionState.TUNNEL_ESTABLISHED).isTunnelUp)
        assertTrue(VpnStatus(VpnConnectionState.TRAFFIC_VERIFIED).isTunnelUp)
    }

    @Test
    fun tunnelEstablishedLabelDoesNotClaimVerifiedTraffic() {
        val label = VpnConnectionState.TUNNEL_ESTABLISHED.displayLabel
        assertTrue(label.contains("تأیید نشده"))
        assertFalse(label == VpnConnectionState.TRAFFIC_VERIFIED.displayLabel)
    }

    @Test
    fun storeKeepsAndClearsTheLatestStatus() {
        VpnStatusStore.clear()
        assertNull(VpnStatusStore.latest)

        val status = VpnStatus(VpnConnectionState.TUNNEL_ESTABLISHED, "up")
        VpnStatusStore.publish(status)
        assertEquals(status, VpnStatusStore.latest)

        VpnStatusStore.clear()
        assertNull(VpnStatusStore.latest)
    }
}
