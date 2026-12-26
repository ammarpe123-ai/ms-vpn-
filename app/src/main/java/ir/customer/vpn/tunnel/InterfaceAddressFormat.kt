package ir.customer.vpn.tunnel

/**
 * Formats network-interface addresses for the libbox core.
 *
 * libbox parses the interface address list with `netip.MustParsePrefix`, which panics on
 * an IPv6 zone id (for example `fe80::1%wlan0`). A panic inside the Go runtime aborts the
 * whole process, so a zone id must never reach libbox. [java.net.Inet6Address.getHostAddress]
 * includes the zone for link-local addresses, hence the stripping here.
 */
object InterfaceAddressFormat {
    /** Removes an IPv6 scope/zone suffix (`%wlan0`) from a host address. */
    fun stripZone(hostAddress: String): String = hostAddress.substringBefore('%')

    /** Builds a zone-free CIDR string accepted by `netip.ParsePrefix`. */
    fun cidr(hostAddress: String, networkPrefixLength: Int): String =
        "${stripZone(hostAddress)}/$networkPrefixLength"
}
