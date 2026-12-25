package ir.customer.vpn.config

import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.util.Base64

/**
 * JSONObject accepts duplicate object keys and keeps the last value. Scan the JSON
 * token stream first so ambiguous configurations are rejected before JSONObject parses it.
 */
internal object JsonDuplicateKeyScanner {
    fun hasUniqueKeys(json: String): Boolean =
        runCatching { Scanner(json).parseDocument() }.getOrDefault(false)

    private class Scanner(private val json: String) {
        private var index = 0

        fun parseDocument(): Boolean {
            val valid = parseValue()
            skipWhitespace()
            return valid && index == json.length
        }

        private fun skipWhitespace() {
            while (index < json.length && json[index].isWhitespace()) index++
        }

        private fun readString(): String {
            require(index < json.length && json[index] == '"')
            index++
            val result = StringBuilder()
            while (index < json.length) {
                val char = json[index++]
                when {
                    char == '"' -> return result.toString()
                    char == '\\' -> {
                        require(index < json.length)
                        when (val escaped = json[index++]) {
                            '"', '\\', '/' -> result.append(escaped)
                            'b' -> result.append('\b')
                            'f' -> result.append('\u000c')
                            'n' -> result.append('\n')
                            'r' -> result.append('\r')
                            't' -> result.append('\t')
                            'u' -> {
                                require(index + 4 <= json.length)
                                result.append(json.substring(index, index + 4).toInt(16).toChar())
                                index += 4
                            }
                            else -> throw IllegalArgumentException("Invalid JSON escape")
                        }
                    }
                    char.code < 0x20 -> throw IllegalArgumentException("Invalid JSON string")
                    else -> result.append(char)
                }
            }
            throw IllegalArgumentException("Unterminated JSON string")
        }

        private fun parseValue(): Boolean {
            skipWhitespace()
            if (index >= json.length) return false
            return when (json[index]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> { readString(); true }
                else -> {
                    val start = index
                    while (index < json.length &&
                        json[index] !in charArrayOf(',', '}', ']', ' ', '\n', '\r', '\t')
                    ) index++
                    index > start
                }
            }
        }

        private fun parseObject(): Boolean {
            index++
            skipWhitespace()
            if (index < json.length && json[index] == '}') { index++; return true }
            val keys = HashSet<String>()
            while (index < json.length) {
                skipWhitespace()
                if (index >= json.length || json[index] != '"') return false
                if (!keys.add(readString())) return false
                skipWhitespace()
                if (index >= json.length || json[index++] != ':') return false
                if (!parseValue()) return false
                skipWhitespace()
                if (index >= json.length) return false
                when (json[index++]) {
                    '}' -> return true
                    ',' -> Unit
                    else -> return false
                }
            }
            return false
        }

        private fun parseArray(): Boolean {
            index++
            skipWhitespace()
            if (index < json.length && json[index] == ']') { index++; return true }
            while (index < json.length) {
                if (!parseValue()) return false
                skipWhitespace()
                if (index >= json.length) return false
                when (json[index++]) {
                    ']' -> return true
                    ',' -> Unit
                    else -> return false
                }
            }
            return false
        }
    }
}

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

    fun parse(input: String): SubscriptionContent {
        if (input.isBlank()) throw SubscriptionParseException("اشتراک خالی است.")
        if (input.length > MAX_INPUT_CHARS) {
            throw SubscriptionParseException("حجم اطلاعات اشتراک بیش از حد مجاز است.")
        }

        val normalized = decodeIfBase64(input.trim()).trim()
        if (normalized.startsWith("{")) {
            if (!JsonDuplicateKeyScanner.hasUniqueKeys(normalized)) {
                throw SubscriptionParseException("JSON اشتراک دارای کلید تکراری یا ساختار مبهم است.")
            }
            val root = try {
                JSONObject(normalized)
            } catch (_: Exception) {
                throw SubscriptionParseException("ساختار JSON اشتراک معتبر نیست.")
            }
            validateSingBoxStructure(root)
            try {
                // Payload egress and, for configs with a TUN inbound, the DNS policy.
                SingBoxConfigSecurityValidator.requireSecureDns(root)
            } catch (error: IllegalArgumentException) {
                throw SubscriptionParseException(
                    error.message ?: "پیکربندی اشتراک رمزنگاری‌شده یا DNS امن ندارد."
                )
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

    private fun validateSingBoxStructure(root: JSONObject) {
        val outbounds = if (root.has("outbounds") && !root.isNull("outbounds")) {
            root.optJSONArray("outbounds")
                ?: throw SubscriptionParseException("فهرست outbounds در JSON معتبر نیست.")
        } else {
            null
        }
        val endpoints = if (root.has("endpoints") && !root.isNull("endpoints")) {
            root.optJSONArray("endpoints")
                ?: throw SubscriptionParseException("فهرست endpoints در JSON معتبر نیست.")
        } else {
            null
        }
        if ((outbounds == null || outbounds.length() == 0) &&
            (endpoints == null || endpoints.length() == 0)
        ) {
            throw SubscriptionParseException("فهرست outbounds یا endpoints در JSON خالی است.")
        }
        outbounds?.let { validateTypedEntries(it, "outbounds", requireTagUniqueness = true) }
        endpoints?.let { validateTypedEntries(it, "endpoints", requireTagUniqueness = true) }

        if (root.has("inbounds") && !root.isNull("inbounds")) {
            val inbounds = root.optJSONArray("inbounds")
                ?: throw SubscriptionParseException("ساختار inbounds معتبر نیست.")
            validateTypedEntries(inbounds, "inbounds", requireTagUniqueness = true)
        }

        if (root.has("dns") && !root.isNull("dns")) {
            val dns = root.optJSONObject("dns")
                ?: throw SubscriptionParseException("ساختار dns معتبر نیست.")
            if (dns.has("servers") && !dns.isNull("servers")) {
                val servers = dns.optJSONArray("servers")
                    ?: throw SubscriptionParseException("فهرست dns.servers معتبر نیست.")
                validateTypedEntries(servers, "dns.servers", requireTagUniqueness = true)
            }
        }

        if (root.has("route") && !root.isNull("route")) {
            val route = root.optJSONObject("route")
                ?: throw SubscriptionParseException("ساختار route معتبر نیست.")
            if (route.has("rules") && !route.isNull("rules") &&
                route.optJSONArray("rules") == null
            ) {
                throw SubscriptionParseException("فهرست route.rules معتبر نیست.")
            }
        }
    }

    private fun validateTypedEntries(
        entries: JSONArray,
        fieldName: String,
        requireTagUniqueness: Boolean
    ) {
        val tags = HashSet<String>()
        for (index in 0 until entries.length()) {
            val entry = entries.optJSONObject(index)
                ?: throw SubscriptionParseException("ساختار یکی از موارد $fieldName معتبر نیست.")
            if (entry.optString("type").isBlank()) {
                throw SubscriptionParseException("نوع یکی از موارد $fieldName مشخص نشده است.")
            }
            if (entry.has("tag")) {
                val tag = entry.optString("tag")
                if (tag.isBlank()) {
                    throw SubscriptionParseException("برچسب یکی از موارد $fieldName خالی است.")
                }
                if (requireTagUniqueness && !tags.add(tag)) {
                    throw SubscriptionParseException("برچسب تکراری در $fieldName وجود دارد.")
                }
            }
        }
    }

    private fun decodeIfBase64(value: String): String {
        if (value.startsWith("{") || value.contains("://")) return value
        val compact = value.filterNot(Char::isWhitespace)
        if (compact.length < 16 || !compact.matches(Regex("[A-Za-z0-9_+/=-]+"))) return value

        val decoded = runCatching { Base64.getUrlDecoder().decode(compact) }
            .recoverCatching { Base64.getMimeDecoder().decode(compact) }
            .getOrNull()
            ?: return value

        val text = decoded.toString(Charsets.UTF_8)
        val printableRatio = text.count { it == '\n' || it == '\r' || it == '\t' || it >= ' ' }
            .toDouble() / text.length.coerceAtLeast(1)
        val decodedText = text.trimStart()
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
        val scheme = runCatching { URI(value).scheme?.lowercase() }.getOrNull() ?: return null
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
