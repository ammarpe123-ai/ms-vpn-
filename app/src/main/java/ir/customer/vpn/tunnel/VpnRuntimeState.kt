package ir.customer.vpn.tunnel

internal object VpnRuntimeState {
    /**
     * Reconciles the last broadcast state with the platform's view of an active
     * VPN network. A stale "started" state is downgraded when no VPN network
     * exists, so a reopened UI cannot claim a tunnel that is no longer up.
     */
    private val TERMINAL_STATES = setOf(
        "disconnecting",
        "trial_expired",
        "session_unverified",
        "failed"
    )

    fun reconcile(stored: ServiceStatus, vpnActive: Boolean): ServiceStatus = when {
        // A tunnel that is being torn down (or was already revoked) must not be
        // reported as healthy just because the platform VPN network still exists.
        vpnActive && stored.state in TERMINAL_STATES -> stored
        vpnActive -> ServiceStatus("started", "تونل VPN روی دستگاه فعال است.")
        stored.state == "started" -> ServiceStatus("disconnected", "اتصال VPN فعال نیست.")
        else -> stored
    }
}
