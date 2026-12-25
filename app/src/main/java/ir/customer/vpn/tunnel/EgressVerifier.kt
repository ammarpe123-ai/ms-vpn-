package ir.customer.vpn.tunnel

import ir.customer.vpn.api.EgressObservation

enum class EgressVerdict {
    VERIFIED,
    NOT_VERIFIED,
}

enum class EgressReason {
    TUNNEL_DOWN,
    PROBE_FAILED,
    NONCE_MISMATCH,
    NO_DIRECT_BASELINE,
    INVALID_ADDRESS,
    ADDRESS_FAMILY_MISMATCH,
    SAME_EGRESS_IP,
}

data class EgressAssessment(
    val verified: Boolean,
    val verdict: EgressVerdict,
    val reason: EgressReason?,
)

/**
 * Compares the address the backend observed while the TUN was up with a direct
 * baseline. Different public addresses are the minimum evidence that the probe
 * actually changed egress; equal addresses mean the probe did not leave the tunnel.
 *
 * No device-side data-plane probe is connected yet, so the service never publishes
 * a verification claim from this class. It stays unit-tested and ready for that
 * integration, and it fails closed for private, special-purpose, or malformed input.
 */
object EgressVerifier {
    fun assess(
        tunnelUp: Boolean,
        nonce: String,
        observed: EgressObservation?,
        direct: String?,
    ): EgressAssessment {
        if (!tunnelUp) return notVerified(EgressReason.TUNNEL_DOWN)
        if (observed == null) return notVerified(EgressReason.PROBE_FAILED)
        if (observed.nonce != nonce) return notVerified(EgressReason.NONCE_MISMATCH)
        val baseline = direct?.trim()
        if (baseline.isNullOrEmpty()) return notVerified(EgressReason.NO_DIRECT_BASELINE)

        val observedAddress = parsePublic(observed.observedIp)
            ?: return notVerified(EgressReason.INVALID_ADDRESS)
        val directAddress = parsePublic(baseline)
            ?: return notVerified(EgressReason.INVALID_ADDRESS)
        if (observedAddress.family != directAddress.family) {
            return notVerified(EgressReason.ADDRESS_FAMILY_MISMATCH)
        }
        if (observedAddress.bytes.contentEquals(directAddress.bytes)) {
            return notVerified(EgressReason.SAME_EGRESS_IP)
        }
        return EgressAssessment(true, EgressVerdict.VERIFIED, null)
    }

    fun isPublicAddress(address: String): Boolean = parsePublic(address) != null

    private fun notVerified(reason: EgressReason) =
        EgressAssessment(false, EgressVerdict.NOT_VERIFIED, reason)

    private data class ParsedAddress(val family: Int, val bytes: ByteArray)

    private fun parsePublic(address: String): ParsedAddress? {
        val parsed = parseLiteral(address) ?: return null
        return if (isPublicRange(parsed)) parsed else null
    }

    private fun parseLiteral(address: String): ParsedAddress? {
        val text = address.trim()
        if (text.isEmpty()) return null
        return if (':' in text) parseIpv6(text) else parseIpv4(text)
    }

    private fun parseIpv4(text: String): ParsedAddress? {
        val parts = text.split('.')
        if (parts.size != 4) return null
        val bytes = ByteArray(4)
        for (index in 0 until 4) {
            val part = parts[index]
            // Reject leading zeros: "010" is octal-looking and ambiguous.
            if (part.isEmpty() || part.length > 3) return null
            if (part.length > 1 && part[0] == '0') return null
            if (!part.all { it in '0'..'9' }) return null
            val value = part.toInt()
            if (value !in 0..255) return null
            bytes[index] = value.toByte()
        }
        return ParsedAddress(4, bytes)
    }

    private fun parseIpv6(text: String): ParsedAddress? {
        // Split once on "::" (at most one allowed).
        val doubleColon = text.indexOf("::")
        if (doubleColon >= 0 && text.indexOf("::", doubleColon + 2) >= 0) return null

        val rawHead: List<String>?
        val rawTail: List<String>?
        if (doubleColon >= 0) {
            rawHead = splitGroups(text.substring(0, doubleColon))
            rawTail = splitGroups(text.substring(doubleColon + 2))
        } else {
            rawHead = splitGroups(text)
            rawTail = emptyList()
        }
        val head = rawHead ?: return null
        val tail = rawTail ?: return null

        val groups = ArrayList<ByteArray>()
        var sawIpv4Tail = false
        fun append(part: String): Boolean {
            if (part.contains('.')) {
                if (sawIpv4Tail) return false
                val ipv4 = parseIpv4(part) ?: return false
                sawIpv4Tail = true
                groups.add(ipv4.bytes.copyOfRange(0, 2))
                groups.add(ipv4.bytes.copyOfRange(2, 4))
            } else {
                if (part.isEmpty() || part.length > 4) return false
                if (!part.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return false
                val value = part.toInt(16)
                groups.add(byteArrayOf((value shr 8).toByte(), value.toByte()))
            }
            return true
        }
        for (part in head) if (!append(part)) return null
        val headCount = groups.size
        for (part in tail) if (!append(part)) return null
        val total = groups.size
        if (doubleColon >= 0) {
            if (total > 8) return null
        } else if (total != 8) {
            return null
        }
        val bytes = ByteArray(16)
        var offset = 0
        for (index in 0 until headCount) {
            bytes[offset++] = groups[index][0]
            bytes[offset++] = groups[index][1]
        }
        if (doubleColon >= 0) {
            offset = 16 - (total - headCount) * 2
        }
        for (index in headCount until total) {
            bytes[offset++] = groups[index][0]
            bytes[offset++] = groups[index][1]
        }
        return ParsedAddress(6, bytes)
    }

    private fun splitGroups(section: String): List<String>? {
        if (section.isEmpty()) return emptyList()
        val parts = section.split(':')
        if (parts.any { it.isEmpty() }) return null
        return parts
    }

    private fun isPublicRange(address: ParsedAddress): Boolean =
        if (address.family == 4) isPublicIpv4(address.bytes) else isPublicIpv6(address.bytes)

    private fun isPublicIpv4(bytes: ByteArray): Boolean {
        val a = bytes[0].toInt() and 0xff
        val b = bytes[1].toInt() and 0xff
        val c = bytes[2].toInt() and 0xff
        val d = bytes[3].toInt() and 0xff
        // 0.0.0.0/8 "this network"
        if (a == 0) return false
        // 10.0.0.0/8 private
        if (a == 10) return false
        // 127.0.0.0/8 loopback
        if (a == 127) return false
        // 100.64.0.0/10 carrier-grade NAT
        if (a == 100 && b in 64..127) return false
        // 169.254.0.0/16 link-local
        if (a == 169 && b == 254) return false
        // 172.16.0.0/12 private
        if (a == 172 && b in 16..31) return false
        // 192.168.0.0/16 private
        if (a == 192 && b == 168) return false
        // 192.0.0.0/24 IETF protocol assignments, except the 192.0.0.9/.10 anycast pair.
        if (a == 192 && b == 0 && c == 0 && d != 9 && d != 10) return false
        // 192.0.2.0/24 TEST-NET-1
        if (a == 192 && b == 0 && c == 2) return false
        // 192.88.99.0/24 6to4 relay anycast
        if (a == 192 && b == 88 && c == 99) return false
        // 198.18.0.0/15 benchmarking
        if (a == 198 && b in 18..19) return false
        // 198.51.100.0/24 TEST-NET-2
        if (a == 198 && b == 51 && c == 100) return false
        // 203.0.113.0/24 TEST-NET-3
        if (a == 203 && b == 0 && c == 113) return false
        // 224.0.0.0/4 multicast and 240.0.0.0/4 reserved
        if (a >= 224) return false
        return true
    }

    private fun isPublicIpv6(bytes: ByteArray): Boolean {
        fun unsigned(index: Int) = bytes[index].toInt() and 0xff
        // ::/128 unspecified and ::1/128 loopback
        if (bytes.all { it.toInt() == 0 }) return false
        if ((0 until 15).all { bytes[it].toInt() == 0 } && unsigned(15) == 1) return false
        // fe80::/10 link-local and fc00::/7 unique-local
        if (unsigned(0) == 0xfe && (unsigned(1) and 0xc0) == 0x80) return false
        if ((unsigned(0) and 0xfe) == 0xfc) return false
        // 2001::/23 special-purpose block: Teredo, benchmarking, ORCHID.
        if (unsigned(0) == 0x20 && unsigned(1) == 0x01) {
            val third = unsigned(2)
            val fourth = unsigned(3)
            // 2001:0000::/32 Teredo and 2001:0001::/32
            if (third == 0x00 && (fourth == 0x00 || fourth == 0x01)) return false
            // 2001:2::/48 benchmarking
            if (third == 0x00 && fourth == 0x02 && unsigned(4) == 0 && unsigned(5) == 0) return false
            // 2001:20::/28 ORCHIDv2
            if (third == 0x00 && fourth == 0x20 && (unsigned(4) and 0xf0) == 0) return false
        }
        // 2001:db8::/32 documentation
        if (unsigned(0) == 0x20 && unsigned(1) == 0x01 &&
            unsigned(2) == 0x0d && unsigned(3) == 0xb8
        ) {
            return false
        }
        // 2002::/16 6to4
        if (unsigned(0) == 0x20 && unsigned(1) == 0x02) return false
        // 3fff::/20 documentation
        if (unsigned(0) == 0x3f && unsigned(1) == 0xff && (unsigned(2) and 0xf0) == 0) return false
        return true
    }
}
