package ir.customer.vpn.config

import org.json.JSONObject
import java.util.Base64

enum class ProtocolFamily {
    VLESS, VMESS, TROJAN, SHADOWSOCKS, HYSTERIA2, TUIC, WIREGUARD, SOCKS, HTTP, UNKNOWN
}

data class ServerLink(
    val protocol: ProtocolFamily,
    /** Contains credentials; keep in memory only and never log or persist raw values. */
    val rawUri: String
)

sealed class SubscriptionContent {
    data class SingBoxJson(val rawJson: String) : SubscriptionContent()
    data class ShareLinks(val servers: List<ServerLink>) : SubscriptionContent()
    data class Unsupported(val reason: String) : SubscriptionContent()
}

class SubscriptionParseException(message: String) : IllegalArgumentException(message)

/**
 * Detects common subscription payload shapes without printing or persisting credentials.
 * Share links are classified only; conversion to sing-box outbounds is a separate,
 * protocol-specific step and must be validated against the actual customer feed.
 */
object SubscriptionParser {
    private const val MAX_INPUT_CHARS = 2 * 1024 * 1024
    private val BASE64_PATTERN = Regex("[A-Za-z0-9_+/=-]+")
    private val SCHEME_PATTERN = Regex("[A-Za-z][A-Za-z0-9+.-]*")

    fun parse(input: String): SubscriptionContent {
        val trimmed = input.trim().trimStart('\uFEFF')
        if (trimmed.isBlank()) throw SubscriptionParseException("اشتراک خالی است.")
        if (trimmed.length > MAX_INPUT_CHARS) {
            throw SubscriptionParseException("حجم اطلاعات اشتراک بیش از حد مجاز است.")
        }

        val normalized = decodeIfBase64(trimmed).trim().trimStart('\uFEFF')
        if (normalized.startsWith("{")) {
            val root = try {
                JSONObject(normalized)
            } catch (_: Exception) {
                throw SubscriptionParseException("ساختار JSON اشتراک معتبر نیست.")
            }
            val outbounds = root.optJSONArray("outbounds")
                ?: throw SubscriptionParseException("فهرست outbounds در JSON وجود ندارد یا معتبر نیست.")
            if (outbounds.length() == 0) {
                throw SubscriptionParseException("فهرست outbounds خالی است.")
            }
            for (index in 0 until outbounds.length()) {
                val outbound = outbounds.optJSONObject(index)
                    ?: throw SubscriptionParseException("ساختار یکی از outbounds معتبر نیست.")
                if (outbound.optString("type").isBlank()) {
                    throw SubscriptionParseException("نوع یکی از outbounds مشخص نشده است.")
                }
            }
            return SubscriptionContent.SingBoxJson(normalized)
        }

        val links = normalized.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .mapNotNull(::parseLink)
            .toList()

        return if (links.isNotEmpty()) {
            SubscriptionContent.ShareLinks(links)
        } else {
            SubscriptionContent.Unsupported("هیچ لینک پروتکل پشتیبانی‌شده‌ای در اشتراک پیدا نشد.")
        }
    }

    private fun decodeIfBase64(value: String): String {
        if (value.startsWith("{") || value.contains("://")) return value
        val compact = value.filterNot(Char::isWhitespace)
        if (compact.length < 16 || !compact.matches(BASE64_PATTERN)) return value

        val decoded = runCatching { Base64.getUrlDecoder().decode(compact) }
            .recoverCatching { Base64.getMimeDecoder().decode(compact) }
            .getOrNull()
            ?: return value

        val text = decoded.toString(Charsets.UTF_8)
        val printableRatio = text.count { it == '\n' || it == '\r' || it == '\t' || it >= ' ' }
            .toDouble() / text.length.coerceAtLeast(1)
        val decodedText = text.trimStart().trimStart('\uFEFF')
        return if (
            printableRatio > 0.95 &&
            (text.contains("://") || decodedText.startsWith("{"))
        ) {
            text
        } else {
            value
        }
    }

    private fun parseLink(value: String): ServerLink? {
        // java.net.URI rejects share links whose display-name fragment contains a
        // space or another non-URI character. Classification only needs the scheme,
        // so read it directly instead of silently dropping a valid VLESS link.
        val scheme = value.substringBefore("://", "").lowercase()
        if (!SCHEME_PATTERN.matches(scheme)) return null
        val protocol = when (scheme) {
            "vless" -> ProtocolFamily.VLESS
            "vmess" -> ProtocolFamily.VMESS
            "trojan" -> ProtocolFamily.TROJAN
            "ss", "shadowsocks" -> ProtocolFamily.SHADOWSOCKS
            "hysteria2", "hy2" -> ProtocolFamily.HYSTERIA2
            "tuic" -> ProtocolFamily.TUIC
            "wireguard", "wg" -> ProtocolFamily.WIREGUARD
            "socks", "socks5" -> ProtocolFamily.SOCKS
            "http" -> ProtocolFamily.HTTP
            else -> return null
        }
        return ServerLink(protocol, value)
    }
}
