package ir.customer.vpn.tunnel

/**
 * Canonical connection state shared by the service, the ViewModel, and the UI.
 *
 * `TUNNEL_ESTABLISHED` means the libbox core started and Android created a real TUN.
 * It does not prove that packets left through the proxy. `TRAFFIC_VERIFIED` is
 * reserved for a device-side data-plane probe and is never published by the current
 * implementation.
 */
enum class VpnConnectionState(val displayLabel: String) {
    DISCONNECTED("قطع"),
    CONNECTING("در حال اتصال"),
    TUNNEL_ESTABLISHED("تونل برقرار (ترافیک تأیید نشده)"),
    TRAFFIC_VERIFIED("ترافیک تأییدشده"),
    FAILED("ناموفق"),
}

data class VpnStatus(
    val state: VpnConnectionState,
    val message: String = "",
    val code: String = "",
) {
    val trafficVerified: Boolean
        get() = state == VpnConnectionState.TRAFFIC_VERIFIED &&
            code == VpnStatusMapper.WIRE_TRAFFIC_VERIFIED

    val apiReachable: Boolean
        get() = state == VpnConnectionState.TUNNEL_ESTABLISHED &&
            code == VpnStatusMapper.WIRE_API_REACHABLE

    val isTunnelUp: Boolean
        get() = state == VpnConnectionState.TUNNEL_ESTABLISHED ||
            state == VpnConnectionState.TRAFFIC_VERIFIED
}

/**
 * Maps the signature-protected status broadcast onto [VpnStatus].
 *
 * The mapping is fail-closed: unknown or inconsistent wire values become FAILED, and
 * a verification claim without the matching code is downgraded to TUNNEL_ESTABLISHED.
 */
object VpnStatusMapper {
    const val WIRE_CONNECTING = "connecting"
    const val WIRE_DISCONNECTED = "disconnected"
    const val WIRE_TUNNEL_ESTABLISHED = "tunnel_established"
    const val WIRE_TRAFFIC_VERIFIED = "traffic_verified"
    const val WIRE_FAILED = "failed"
    const val WIRE_TRIAL_EXPIRED = "trial_expired"
    const val WIRE_SESSION_UNVERIFIED = "session_unverified"
    const val WIRE_API_REACHABLE = "api_reachable"
    const val WIRE_API_UNREACHABLE = "api_unreachable"

    fun fromBroadcast(state: String?, code: String?, message: String?): VpnStatus {
        val normalizedCode = code?.trim()?.lowercase().orEmpty()
        val cleaned = VpnFailures.sanitize(message)
        val canonical = when (state?.trim()?.lowercase()) {
            null, "" -> VpnConnectionState.DISCONNECTED
            WIRE_CONNECTING -> VpnConnectionState.CONNECTING
            WIRE_DISCONNECTED, WIRE_TRIAL_EXPIRED -> VpnConnectionState.DISCONNECTED
            // Legacy "connected" meant the TUN was up; it never implied egress.
            WIRE_TUNNEL_ESTABLISHED, "connected" -> VpnConnectionState.TUNNEL_ESTABLISHED
            WIRE_TRAFFIC_VERIFIED -> if (normalizedCode == WIRE_TRAFFIC_VERIFIED) {
                VpnConnectionState.TRAFFIC_VERIFIED
            } else {
                VpnConnectionState.TUNNEL_ESTABLISHED
            }
            WIRE_FAILED, WIRE_SESSION_UNVERIFIED -> VpnConnectionState.FAILED
            else -> VpnConnectionState.FAILED
        }
        return VpnStatus(canonical, cleaned, normalizedCode)
    }
}

/** Process-wide last published status; survives service/Activity recreation. */
object VpnStatusStore {
    @Volatile
    var latest: VpnStatus? = null
        private set

    @Synchronized
    fun publish(status: VpnStatus) {
        latest = status
    }

    @Synchronized
    fun clear() {
        latest = null
    }
}
