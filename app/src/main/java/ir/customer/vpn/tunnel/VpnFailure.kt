package ir.customer.vpn.tunnel

/**
 * Start-up and runtime failure classes that the UI and diagnostics need to tell apart.
 * Kept free of Android imports so the mapping can be unit tested on the JVM.
 */
enum class VpnFailureCode(val state: String) {
    PERMISSION_DENIED("permission_denied"),
    INVALID_CONFIG("invalid_config"),
    CORE_START_FAILED("core_start_failed"),
    TUN_ESTABLISH_FAILED("tun_failed"),
    STARTUP_TIMEOUT("startup_timeout"),
    NETWORK_UNAVAILABLE("network_error"),
    SESSION_UNVERIFIED("session_unverified"),
    UNKNOWN("failed"),
}

class VpnStartFailure(val code: VpnFailureCode, cause: Throwable? = null) :
    Exception(code.name, cause)

object VpnFailures {
    fun message(code: VpnFailureCode): String = when (code) {
        VpnFailureCode.PERMISSION_DENIED -> "مجوز VPN اندروید صادر نشده است."
        VpnFailureCode.INVALID_CONFIG -> "پیکربندی sing-box معتبر نیست یا ورودی TUN ندارد."
        VpnFailureCode.CORE_START_FAILED -> "هسته sing-box اجرا نشد."
        VpnFailureCode.TUN_ESTABLISH_FAILED -> "رابط TUN اندروید ساخته نشد."
        VpnFailureCode.STARTUP_TIMEOUT -> "راه‌اندازی هسته VPN در مهلت مقرر کامل نشد."
        VpnFailureCode.NETWORK_UNAVAILABLE -> "شبکه اینترنت در دسترس نیست."
        VpnFailureCode.SESSION_UNVERIFIED -> "نشست حساب تأیید نشد؛ اشتراک یا سهمیه رایگان را بررسی کن."
        VpnFailureCode.UNKNOWN -> "راه‌اندازی VPN ناموفق بود."
    }

    fun message(code: VpnFailureCode, detail: String?): String {
        val clean = sanitize(detail)
        return if (clean.isEmpty()) message(code) else "${message(code)} ($clean)"
    }

    /** Removes URLs, identifiers, tokens and addresses so engine text is safe to display or log. */
    fun sanitize(message: String?, maxLength: Int = 160): String {
        if (message.isNullOrBlank()) return ""
        var text = message
        text = text.replace(Regex("[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}"), "<id>")
        text = text.replace(Regex("[A-Za-z][A-Za-z0-9+.-]*://\\S+"), "<url>")
        text = text.replace(Regex("\\b(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d+)?\\b"), "<addr>")
        text = text.replace(
            Regex("""(?i)\b(password|passwd|token|access_token|refresh_token|api[_-]?key|secret|private[_-]?key|authorization|credential|uuid)\s*[:=]\s*(\"[^\"]*\"|'[^']*'|[^\s,;]+)"""),
            "\$1=<redacted>"
        )
        text = text.replace(Regex("(?i)\\bBearer\\s+[^\\s,;]+"), "Bearer <redacted>")
        text = text.replace(Regex("\\b[A-Za-z0-9_+/=-]{24,}\\b"), "<token>")
        text = text.replace(Regex("\\s+"), " ").trim()
        return text.take(maxLength.coerceAtLeast(0))
    }
}

/**
 * Classifies sanitized engine log lines so a failed handshake is reported as a network
 * problem instead of being silently swallowed. Raw messages are never logged or shown.
 */
object EngineMessageClassifier {
    private val networkMarkers = listOf(
        "timeout",
        "timed out",
        "connection refused",
        "connection reset",
        "reset by peer",
        "network is unreachable",
        "network is down",
        "no route to host",
        "broken pipe",
        "bad handshake",
        "handshake failed",
        "handshake error",
        "tls: ",
        "certificate",
        "i/o error",
        "dial tcp",
        "failed to connect",
    )

    fun classify(message: String?): VpnFailureCode? {
        val text = message?.lowercase() ?: return null
        if (text.isBlank()) return null
        return if (networkMarkers.any { it in text }) VpnFailureCode.NETWORK_UNAVAILABLE else null
    }
}

/**
 * Reports "tunnel established" only after the core start call returned and a real
 * Android TUN descriptor exists. Both facts must be observed independently.
 */
class ConnectionGate {
    @Volatile private var coreStarted = false
    @Volatile private var tunEstablished = false

    fun reset() {
        coreStarted = false
        tunEstablished = false
    }

    fun onCoreStarted() {
        coreStarted = true
    }

    fun onTunEstablished() {
        tunEstablished = true
    }

    val isConnected: Boolean
        get() = coreStarted && tunEstablished
}
