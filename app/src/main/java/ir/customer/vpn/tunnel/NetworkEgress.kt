package ir.customer.vpn.tunnel

/**
 * Android's default-network callback reports the VPN interface itself since
 * Android P. Binding sing-box's outbound sockets to its own TUN device creates a
 * routing loop, so only a validated, non-VPN network with internet access is a
 * valid egress.
 *
 * Selection never falls back to an arbitrary first network: it prefers the
 * platform's active network when it is usable and otherwise picks the
 * best-ranked validated non-VPN candidate deterministically.
 */
internal object NetworkEgress {
    const val RANK_OTHER = 0
    const val RANK_CELLULAR = 1
    const val RANK_ETHERNET = 2
    const val RANK_WIFI = 3

    data class Facts(
        val hasInternet: Boolean,
        val validated: Boolean,
        val isVpn: Boolean,
        val transportRank: Int = RANK_OTHER
    )

    data class Candidate<T>(val network: T, val facts: Facts, val key: String)

    fun isUsable(facts: Facts): Boolean =
        facts.hasInternet && facts.validated && !facts.isVpn

    fun isUsable(hasInternet: Boolean, validated: Boolean, isVpn: Boolean): Boolean =
        isUsable(Facts(hasInternet, validated, isVpn))

    fun rankOf(hasWifi: Boolean, hasEthernet: Boolean, hasCellular: Boolean): Int = when {
        hasWifi -> RANK_WIFI
        hasEthernet -> RANK_ETHERNET
        hasCellular -> RANK_CELLULAR
        else -> RANK_OTHER
    }

    fun <T> selectDefault(
        active: T?,
        activeFacts: Facts?,
        candidates: List<Candidate<T>>
    ): T? {
        if (active != null && activeFacts != null && isUsable(activeFacts)) return active
        return candidates
            .filter { isUsable(it.facts) }
            .sortedWith(
                compareByDescending<Candidate<T>> { it.facts.transportRank }
                    .thenBy { it.key }
            )
            .firstOrNull()
            ?.network
    }
}
