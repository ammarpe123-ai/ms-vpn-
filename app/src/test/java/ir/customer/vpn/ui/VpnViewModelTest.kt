package ir.customer.vpn.ui

import ir.customer.vpn.tunnel.VpnStatusMapper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnViewModelTest {
    @Test
    fun networkLossDuringTunnelShowsActionableWarning() {
        val viewModel = VpnViewModel()
        viewModel.onServiceStatus(VpnStatusMapper.WIRE_TUNNEL_ESTABLISHED, "", "tunnel up")
        assertTrue(viewModel.tunnelActive)

        viewModel.onNetworkChanged(false)

        assertFalse(viewModel.networkAvailable)
        assertTrue(viewModel.message.contains("شبکه فیزیکی قطع شد"))
    }

    @Test
    fun networkRecoveryClearsOutageAndReportsRouteRecovery() {
        val viewModel = VpnViewModel()
        viewModel.onServiceStatus(VpnStatusMapper.WIRE_TUNNEL_ESTABLISHED, "", "")
        viewModel.onNetworkChanged(false)

        viewModel.onNetworkChanged(true)

        assertTrue(viewModel.networkAvailable)
        assertTrue(viewModel.message.contains("شبکه بازگشت"))
    }

    @Test
    fun networkLossWhileDisconnectedDoesNotClaimTunnelFailure() {
        val viewModel = VpnViewModel()
        viewModel.onNetworkChanged(false)

        assertFalse(viewModel.networkAvailable)
        assertEquals("", viewModel.message)
        assertFalse(viewModel.tunnelActive)
    }

    @Test
    fun connectingIsActiveButNotVerified() {
        val viewModel = VpnViewModel()
        viewModel.onServiceStatus(VpnStatusMapper.WIRE_CONNECTING, "", "")

        assertTrue(viewModel.tunnelActive)
        assertFalse(viewModel.connectionStatus.trafficVerified)
    }
}
