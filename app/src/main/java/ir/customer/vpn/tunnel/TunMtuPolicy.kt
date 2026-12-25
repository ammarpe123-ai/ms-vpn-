package ir.customer.vpn.tunnel

/**
 * Keeps imported TUN MTUs within a conservative range for Android mobile networks.
 * Invalid, missing, or unusually large values fall back to a safe mobile default.
 */
internal object TunMtuPolicy {
    const val MIN_SUPPORTED_MTU = 1280
    const val MAX_SUPPORTED_MTU = 1500
    const val FALLBACK_MTU = 1500

    fun resolve(requestedMtu: Int): Int =
        requestedMtu.takeIf { it in MIN_SUPPORTED_MTU..MAX_SUPPORTED_MTU } ?: FALLBACK_MTU
}
