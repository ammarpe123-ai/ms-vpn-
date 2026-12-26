package ir.customer.vpn.tunnel

import java.net.Inet6Address
import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class InterfaceAddressFormatTest {
    @Test
    fun linkLocalIpv6ScopeIsRemovedBeforeBuildingAPrefix() {
        val bytes = ByteArray(16).also {
            it[0] = 0xfe.toByte()
            it[1] = 0x80.toByte()
            it[15] = 0x01
        }
        val scoped = Inet6Address.getByAddress("wlan0", bytes, 2)
        assertTrue("precondition: address must carry a scope", scoped.hostAddress.contains('%'))

        val prefix = scoped.interfacePrefix(64)
        assertFalse("sing-box rejects IPv6 zones in netip.MustParsePrefix: $prefix", prefix.contains('%'))
        assertEquals("${Inet6Address.getByAddress(bytes).hostAddress}/64", prefix)
    }

    @Test
    fun globalIpv6AndIpv4PrefixesAreUnchanged() {
        val global = InetAddress.getByName("2001:db8::1")
        assertEquals("${global.hostAddress}/48", global.interfacePrefix(48))
        assertEquals("192.0.2.1/24", InetAddress.getByName("192.0.2.1").interfacePrefix(24))
    }

    @Test
    fun dnsAndGatewayHostAddressesLoseTheirScope() {
        val bytes = ByteArray(16).also {
            it[0] = 0xfe.toByte()
            it[1] = 0x80.toByte()
            it[15] = 0x01
        }
        val scoped = Inet6Address.getByAddress("wlan0", bytes, 2)
        assertFalse(scoped.unscopedHostAddress().contains('%'))
    }
}
