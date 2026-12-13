package ir.customer.vpn.tunnel

import org.json.JSONObject

/**
 * Keeps imported sing-box MTUs inside the range Android VPN interfaces accept
 * safely on mobile networks. Values outside the range (including a missing or
 * oversized imported value) fall back to the conventional 1500 byte MTU.
 */
internal object TunMtu {
    const val DEFAULT = 1500
    private val SAFE_RANGE = 1280..1500

    fun clamp(requested: Int): Int = if (requested in SAFE_RANGE) requested else DEFAULT

    /**
     * sing-box sizes its own stack from the config TUN MTU, while Android applies
     * the value passed to [android.net.VpnService.Builder.setMtu]. Clamping only
     * one side makes the two disagree, so rewrite every TUN inbound before the
     * core sees the document.
     */
    fun normalizeConfig(config: String): String {
        val root = runCatching { JSONObject(config) }.getOrElse {
            throw IllegalArgumentException("ساختار JSON پیکربندی sing-box معتبر نیست.")
        }
        val inbounds = root.optJSONArray("inbounds") ?: return config
        var changed = false
        for (index in 0 until inbounds.length()) {
            val inbound = inbounds.optJSONObject(index) ?: continue
            if (!inbound.optString("type").equals("tun", ignoreCase = true)) continue
            val requested = if (inbound.has("mtu")) inbound.optInt("mtu", 0) else 0
            val safe = clamp(requested)
            if (requested != safe || !inbound.has("mtu")) {
                inbound.put("mtu", safe)
                changed = true
            }
        }
        return if (changed) root.toString() else config
    }
}
