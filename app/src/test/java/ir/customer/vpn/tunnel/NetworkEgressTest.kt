package ir.customer.vpn.tunnel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkEgressTest {
    private fun facts(
        hasInternet: Boolean = true,
        validated: Boolean = true,
        isVpn: Boolean = false,
        rank: Int = NetworkEgress.RANK_OTHER
    ) = NetworkEgress.Facts(hasInternet, validated, isVpn, rank)

    @Test
    fun acceptsValidatedPhysicalNetworkWithInternetAccess() {
        assertTrue(NetworkEgress.isUsable(hasInternet = true, validated = true, isVpn = false))
    }

    @Test
    fun rejectsTheVpnInterfaceItself() {
        // Android P+ default-network callbacks can report the VPN interface.
        // Binding outbound sockets to it would route sing-box into its own TUN.
        assertFalse(NetworkEgress.isUsable(hasInternet = true, validated = true, isVpn = true))
    }

    @Test
    fun rejectsNetworksWithoutInternetAccess() {
        assertFalse(NetworkEgress.isUsable(hasInternet = false, validated = true, isVpn = false))
        assertFalse(NetworkEgress.isUsable(hasInternet = false, validated = true, isVpn = true))
    }

    @Test
    fun rejectsUnvalidatedNetworksSuchAsCaptivePortals() {
        assertFalse(NetworkEgress.isUsable(hasInternet = true, validated = false, isVpn = false))
    }

    @Test
    fun prefersTheActiveNetworkWhenItIsUsable() {
        val active = "wlan0"
        val candidates = listOf(
            NetworkEgress.Candidate("rmnet0", facts(rank = NetworkEgress.RANK_CELLULAR), "rmnet0")
        )
        assertEquals(
            active,
            NetworkEgress.selectDefault(active, facts(rank = NetworkEgress.RANK_WIFI), candidates)
        )
    }

    @Test
    fun fallsBackToBestRankedValidatedNetworkWhenActiveIsTheVpn() {
        val candidates = listOf(
            NetworkEgress.Candidate("rmnet0", facts(rank = NetworkEgress.RANK_CELLULAR), "rmnet0"),
            NetworkEgress.Candidate("wlan0", facts(rank = NetworkEgress.RANK_WIFI), "wlan0"),
            NetworkEgress.Candidate("tun0", facts(isVpn = true, rank = NetworkEgress.RANK_WIFI), "tun0")
        )
        assertEquals(
            "wlan0",
            NetworkEgress.selectDefault("tun0", facts(isVpn = true), candidates)
        )
    }

    @Test
    fun neverSelectsAnUnvalidatedOrVpnCandidate() {
        val candidates = listOf(
            NetworkEgress.Candidate("wlan0", facts(validated = false, rank = NetworkEgress.RANK_WIFI), "wlan0"),
            NetworkEgress.Candidate("tun0", facts(isVpn = true, rank = NetworkEgress.RANK_WIFI), "tun0"),
            NetworkEgress.Candidate("rmnet0", facts(hasInternet = false, rank = NetworkEgress.RANK_CELLULAR), "rmnet0")
        )
        assertNull(NetworkEgress.selectDefault("tun0", facts(isVpn = true), candidates))
    }

    @Test
    fun tieBreakIsDeterministicByInterfaceKey() {
        val candidates = listOf(
            NetworkEgress.Candidate("b", facts(rank = NetworkEgress.RANK_ETHERNET), "eth1"),
            NetworkEgress.Candidate("a", facts(rank = NetworkEgress.RANK_ETHERNET), "eth0")
        )
        assertEquals("a", NetworkEgress.selectDefault(null, null, candidates))
    }

    @Test
    fun ranksWifiAboveEthernetCellularAndOther() {
        assertTrue(NetworkEgress.RANK_WIFI > NetworkEgress.RANK_ETHERNET)
        assertTrue(NetworkEgress.RANK_ETHERNET > NetworkEgress.RANK_CELLULAR)
        assertTrue(NetworkEgress.RANK_CELLULAR > NetworkEgress.RANK_OTHER)
        assertEquals(NetworkEgress.RANK_WIFI, NetworkEgress.rankOf(true, true, true))
        assertEquals(NetworkEgress.RANK_CELLULAR, NetworkEgress.rankOf(false, false, true))
        assertEquals(NetworkEgress.RANK_OTHER, NetworkEgress.rankOf(false, false, false))
    }
}
