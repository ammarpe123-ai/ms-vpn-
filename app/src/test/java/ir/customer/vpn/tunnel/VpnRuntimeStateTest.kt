package ir.customer.vpn.tunnel

import org.junit.Assert.assertEquals
import org.junit.Test

class VpnRuntimeStateTest {
    @Test
    fun activePlatformVpnWinsOverIdleState() {
        val resolved = VpnRuntimeState.reconcile(ServiceStatus("idle", ""), vpnActive = true)
        assertEquals("started", resolved.state)
    }

    @Test
    fun staleStartedStateIsDowngradedWhenNoVpnNetworkExists() {
        val resolved = VpnRuntimeState.reconcile(
            ServiceStatus("started", "connected"),
            vpnActive = false
        )
        assertEquals("disconnected", resolved.state)
    }

    @Test
    fun connectingStateIsPreservedWhileTheTunnelIsBeingSetUp() {
        val stored = ServiceStatus("connecting", "starting")
        assertEquals(stored, VpnRuntimeState.reconcile(stored, vpnActive = false))
    }

    @Test
    fun idleStateIsPreserved() {
        val stored = ServiceStatus("idle", "")
        assertEquals(stored, VpnRuntimeState.reconcile(stored, vpnActive = false))
    }

    @Test
    fun terminalStatesAreNotOverwrittenByALingeringVpnNetwork() {
        listOf("disconnecting", "trial_expired", "session_unverified", "failed").forEach { state ->
            val stored = ServiceStatus(state, "terminal")
            assertEquals(stored, VpnRuntimeState.reconcile(stored, vpnActive = true))
        }
    }
}
