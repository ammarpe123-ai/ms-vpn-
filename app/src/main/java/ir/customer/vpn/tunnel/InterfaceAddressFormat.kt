package ir.customer.vpn.tunnel

import java.net.InetAddress

/**
 * sing-box parses interface addresses with `netip.MustParsePrefix`, which panics when
 * the prefix contains an IPv6 zone. Android reports link-local addresses as
 * `fe80::...%wlan0`, so the scope suffix must be dropped before formatting.
 */
internal fun InetAddress.unscopedHostAddress(): String = hostAddress.substringBefore('%')

internal fun InetAddress.interfacePrefix(prefixLength: Int): String =
    "${unscopedHostAddress()}/$prefixLength"
