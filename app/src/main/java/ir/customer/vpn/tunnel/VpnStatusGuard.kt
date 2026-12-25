package ir.customer.vpn.tunnel

/**
 * Last line of defence before a state leaves the service.
 *
 * A `traffic_verified` claim needs both the matching code and independent device-side
 * egress evidence. Without the evidence it is downgraded to `tunnel_established`.
 */
object VpnStatusGuard {
    fun publishableState(state: String, code: String, deviceEgressVerified: Boolean): String {
        val normalizedState = state.trim().lowercase()
        if (normalizedState != VpnStatusMapper.WIRE_TRAFFIC_VERIFIED) return state
        val normalizedCode = code.trim().lowercase()
        return if (deviceEgressVerified && normalizedCode == VpnStatusMapper.WIRE_TRAFFIC_VERIFIED) {
            VpnStatusMapper.WIRE_TRAFFIC_VERIFIED
        } else {
            VpnStatusMapper.WIRE_TUNNEL_ESTABLISHED
        }
    }
}
