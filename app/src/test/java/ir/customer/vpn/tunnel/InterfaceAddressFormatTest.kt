package ir.customer.vpn.tunnel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/**
 * Regression guard for the IPv6 zone-id crash: libbox parses interface addresses with
 * `netip.MustParsePrefix`, which panics (aborting the process) when a zone such as
 * `%wlan0` is present. These inputs mirror what [java.net.Inet6Address.getHostAddress]
 * returns for link-local addresses on a real device.
 */
class InterfaceAddressFormatTest {
    @Test
    fun cidrStripsIpv6ZoneFromLinkLocalAddress() {
        val cidr = InterfaceAddressFormat.cidr("fe80::d5b5:bce2:8781:ee01%wlan0", 64)
        assertEquals("fe80::d5b5:bce2:8781:ee01/64", cidr)
        assertFalse("A zone id must never reach netip.ParsePrefix", cidr.contains('%'))
    }

    @Test
    fun cidrKeepsIpv4AddressUnchanged() {
        assertEquals("192.0.2.5/24", InterfaceAddressFormat.cidr("192.0.2.5", 24))
    }

    @Test
    fun cidrKeepsGlobalIpv6WithoutZone() {
        assertEquals("2001:db8::1/128", InterfaceAddressFormat.cidr("2001:db8::1", 128))
    }

    @Test
    fun stripZoneRemovesOnlyTheScopeSuffix() {
        assertEquals("fe80::1", InterfaceAddressFormat.stripZone("fe80::1%wlan0"))
        assertEquals("10.0.0.1", InterfaceAddressFormat.stripZone("10.0.0.1"))
        assertEquals("fe80::1", InterfaceAddressFormat.stripZone("fe80::1"))
    }
}
