package ir.customer.vpn.config

import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

/**
 * Deliberately strict first-stage converter. Only VLESS links with TCP, WebSocket,
 * or gRPC transports are accepted; unsupported options fail closed instead of
 * producing a configuration that looks usable but silently drops settings.
 */
object SubscriptionConverter {
    private val UUID_PATTERN = Regex(
        "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    )
    private val HOST_PATTERN = Regex("[A-Za-z0-9._:-]+")
    private val REALITY_KEY_PATTERN = Regex("[A-Za-z0-9_+/=-]{40,64}")
    private val FINGERPRINT_PATTERN = Regex("[A-Za-z0-9_-]{1,32}")
    private val ALPN_PATTERN = Regex("[A-Za-z0-9./_-]{1,32}")
    private val HEADER_NAME_PATTERN = Regex("[A-Za-z0-9-]{1,64}")
    private val SHORT_ID_PATTERN = Regex("[0-9a-fA-F]{0,16}")

    private const val TAG_PROXY = "proxy"
    private const val TAG_DIRECT = "direct"
    private const val TAG_DNS_REMOTE = "dns-remote"
    private const val TAG_DNS_BOOTSTRAP = "dns-bootstrap"

    /**
     * DoH endpoint used for application DNS. It is dialed through the proxy, so
     * ordinary lookups never go direct and the address only has to be reachable
     * from the proxy egress rather than from the customer's ISP.
     */
    private const val PROXY_DNS_SERVER = "1.1.1.1"
    private const val PROXY_DNS_PORT = 443
    private const val PROXY_DNS_PATH = "/dns-query"

    private val COMMON_QUERY_KEYS = setOf(
        "type", "security", "encryption", "headerType", "flow", "sni", "fp",
        "alpn", "allowInsecure", "pbk", "sid", "spx", "packetEncoding"
    )
    private val WEBSOCKET_QUERY_KEYS = setOf("host", "path", "ed", "eh")
    private val GRPC_QUERY_KEYS = setOf("serviceName", "mode")

    fun toSingBoxConfig(servers: List<ServerLink>): String {
        require(servers.isNotEmpty()) { "هیچ سروری برای تبدیل وجود ندارد." }
        val vless = servers.filter { it.protocol == ProtocolFamily.VLESS }
        if (vless.isEmpty()) {
            val found = servers.map { it.protocol.name.lowercase() }.distinct().sorted()
                .joinToString("، ")
            throw IllegalArgumentException(
                "در این اشتراک لینک VLESS پیدا نشد (پروتکل‌های موجود: $found)؛ " +
                    "در این مرحله فقط VLESS با TCP، WebSocket یا gRPC قابل تبدیل است."
            )
        }
        return buildConfig(vless.first().rawUri).toString()
    }

    internal fun buildConfig(link: String): JSONObject {
        // The fragment is only a display name. java.net.URI rejects fragments with
        // spaces or other non-URI characters, which would reject valid links.
        val withoutFragment = link.trim().substringBefore('#')
        val uri = runCatching { URI(withoutFragment) }
            .getOrElse { throw IllegalArgumentException("ساختار لینک VLESS معتبر نیست.") }
        require(uri.scheme.equals("vless", ignoreCase = true)) { "فقط لینک VLESS پذیرفته می‌شود." }
        val uuid = uri.userInfo?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("شناسه UUID در لینک وجود ندارد.")
        require(!uuid.contains(':')) { "شناسه UUID نباید شامل نام کاربری یا رمز باشد." }
        require(UUID_PATTERN.matches(uuid)) { "شناسه UUID در لینک VLESS معتبر نیست." }
        val host = uri.host?.takeIf { it.isNotBlank() }
            ?.removeSurrounding("[", "]")
            ?: throw IllegalArgumentException("آدرس سرور در لینک معتبر نیست.")
        require(HOST_PATTERN.matches(host)) { "آدرس سرور در لینک معتبر نیست." }
        val port = uri.port
        require(port in 1..65535) { "پورت سرور معتبر نیست." }

        val query = parseQuery(uri.rawQuery)
        val encryption = query["encryption"]
        require(encryption == null || encryption.equals("none", ignoreCase = true)) {
            "پارامتر encryption این لینک پشتیبانی نمی‌شود."
        }

        // sing-box Reality options expose only public_key and short_id. spiderX
        // has no equivalent, so reject it rather than silently dropping it.
        require(query["spx"].isNullOrBlank()) {
            "پارامتر spx (Reality spiderX) توسط sing-box پشتیبانی نمی‌شود."
        }

        val security = query["security"].orEmpty().lowercase()
        val flow = query["flow"].orEmpty()
        require(flow.isEmpty() || flow == "xtls-rprx-vision") {
            "جریان VLESS این لینک پشتیبانی نمی‌شود."
        }
        require(flow.isEmpty() || security == "tls" || security == "reality") {
            "جریان VLESS فقط با TLS یا Reality پشتیبانی می‌شود."
        }

        val transportType = query["type"].orEmpty().lowercase()
        val headerType = query["headerType"].orEmpty().lowercase()
        require(headerType.isEmpty() || headerType == "none") {
            "پوشش HTTP روی انتقال TCP در این نسخه پشتیبانی نمی‌شود."
        }

        val outbound = JSONObject()
            .put("type", "vless")
            .put("tag", TAG_PROXY)
            .put("server", host)
            .put("server_port", port)
            .put("uuid", uuid)
            // Only the proxy server's own hostname is resolved through the
            // platform bootstrap resolver; destination names stay remote.
            .put("domain_resolver", TAG_DNS_BOOTSTRAP)
        if (flow.isNotEmpty()) outbound.put("flow", flow)
        query["packetEncoding"]?.takeIf { it.isNotBlank() }?.let { encoding ->
            require(encoding.equals("xudp", true) || encoding.equals("packetaddr", true)) {
                "مقدار packetEncoding این لینک پشتیبانی نمی‌شود."
            }
            outbound.put("packet_encoding", encoding.lowercase())
        }

        when (security) {
            "", "none" -> Unit
            "tls", "reality" -> {
                val tls = JSONObject().put("enabled", true)
                query["sni"]?.takeIf { it.isNotBlank() }?.let { sni ->
                    requirePrintable(sni, "مقدار sni معتبر نیست.")
                    tls.put("server_name", sni)
                }
                query["allowInsecure"]?.let {
                    require(it.equals("true", true) || it.equals("false", true)) {
                        "مقدار allowInsecure معتبر نیست."
                    }
                    tls.put("insecure", it.toBoolean())
                }
                query["alpn"]?.takeIf { it.isNotBlank() }?.let { value ->
                    val alpns = value.split(',').map(String::trim).filter(String::isNotEmpty)
                    require(alpns.isNotEmpty() && alpns.all { ALPN_PATTERN.matches(it) }) {
                        "مقدار alpn معتبر نیست."
                    }
                    tls.put("alpn", JSONArray(alpns))
                }
                query["fp"]?.takeIf { it.isNotBlank() }?.let { fingerprint ->
                    require(FINGERPRINT_PATTERN.matches(fingerprint)) {
                        "مقدار fingerprint معتبر نیست."
                    }
                    tls.put("utls", JSONObject().put("enabled", true).put("fingerprint", fingerprint))
                }
                if (security == "reality") {
                    require(query["sni"]?.isNotBlank() == true) {
                        "برای Reality باید sni مشخص شده باشد."
                    }
                    val publicKey = query["pbk"]?.takeIf { it.isNotBlank() }
                        ?: throw IllegalArgumentException("کلید عمومی Reality (pbk) وجود ندارد.")
                    require(REALITY_KEY_PATTERN.matches(publicKey)) {
                        "کلید عمومی Reality معتبر نیست."
                    }
                    val shortId = query["sid"].orEmpty()
                    require(SHORT_ID_PATTERN.matches(shortId)) {
                        "شناسه کوتاه Reality معتبر نیست."
                    }
                    require(query["fp"].orEmpty().isNotBlank()) {
                        "برای Reality باید fingerprint مشخص شده باشد."
                    }
                    tls.put("reality", JSONObject()
                        .put("enabled", true)
                        .put("public_key", publicKey)
                        .put("short_id", shortId))
                } else {
                    require(query["pbk"].isNullOrBlank() && query["sid"].isNullOrBlank()) {
                        "پارامترهای Reality با security=tls سازگار نیستند."
                    }
                }
                outbound.put("tls", tls)
            }
            else -> throw IllegalArgumentException("نوع امنیت این لینک VLESS پشتیبانی نمی‌شود.")
        }

        val allowedKeys = when (transportType) {
            "", "tcp" -> COMMON_QUERY_KEYS
            "ws" -> COMMON_QUERY_KEYS + WEBSOCKET_QUERY_KEYS
            "grpc" -> COMMON_QUERY_KEYS + GRPC_QUERY_KEYS
            else -> throw IllegalArgumentException("انتقال $transportType در این نسخه پشتیبانی نمی‌شود.")
        }
        val unsupported = query.keys - allowedKeys
        require(unsupported.isEmpty()) {
            "پارامتر(های) پشتیبانی‌نشده در لینک VLESS: ${unsupported.sorted().joinToString(", ")}"
        }

        when (transportType) {
            "", "tcp" -> Unit
            "ws" -> {
                val transport = JSONObject().put("type", "ws")
                val path = query["path"]?.takeIf { it.isNotEmpty() } ?: "/"
                requirePrintable(path, "مسیر WebSocket معتبر نیست.")
                require(path.startsWith("/")) { "مسیر WebSocket باید با / شروع شود." }
                transport.put("path", path)
                query["host"]?.takeIf { it.isNotBlank() }?.let { hostHeader ->
                    requirePrintable(hostHeader, "مقدار host در لینک معتبر نیست.")
                    transport.put("headers", JSONObject().put("Host", hostHeader))
                }
                query["ed"]?.takeIf { it.isNotBlank() }?.let { earlyData ->
                    val value = earlyData.toIntOrNull()
                    require(value != null && value in 0..65535) {
                        "مقدار early data در لینک معتبر نیست."
                    }
                    transport.put("max_early_data", value)
                }
                query["eh"]?.takeIf { it.isNotBlank() }?.let { headerName ->
                    require(HEADER_NAME_PATTERN.matches(headerName)) {
                        "نام هدر early data معتبر نیست."
                    }
                    transport.put("early_data_header_name", headerName)
                }
                outbound.put("transport", transport)
            }
            "grpc" -> {
                val serviceName = query["serviceName"].orEmpty()
                require(serviceName.isNotBlank()) { "نام سرویس gRPC در لینک وجود ندارد." }
                requirePrintable(serviceName, "نام سرویس gRPC معتبر نیست.")
                val mode = query["mode"].orEmpty().lowercase()
                require(mode.isEmpty() || mode == "gun" || mode == "single") {
                    "حالت gRPC $mode در این نسخه پشتیبانی نمی‌شود."
                }
                outbound.put("transport", JSONObject()
                    .put("type", "grpc")
                    .put("service_name", serviceName))
            }
        }

        require(!(flow.isNotEmpty() && transportType !in listOf("", "tcp"))) {
            "ترکیب flow و transport در این نسخه پشتیبانی نمی‌شود."
        }

        // Application DNS is resolved through the proxy so ordinary lookups do
        // not leak to the local network. The platform bootstrap resolver is used
        // only to resolve the proxy server's own hostname, and it intentionally
        // has no detour: new sing-box DNS servers dial directly by default and
        // reject an explicit detour to an empty direct outbound.
        val dnsRemote = JSONObject()
            .put("type", "https")
            .put("tag", TAG_DNS_REMOTE)
            .put("server", PROXY_DNS_SERVER)
            .put("server_port", PROXY_DNS_PORT)
            .put("path", PROXY_DNS_PATH)
            .put("detour", TAG_PROXY)
        val dnsBootstrap = JSONObject()
            .put("type", "local")
            .put("tag", TAG_DNS_BOOTSTRAP)

        return JSONObject()
            .put("log", JSONObject().put("level", "warn"))
            .put("dns", JSONObject()
                .put("servers", JSONArray().put(dnsRemote).put(dnsBootstrap))
                .put("final", TAG_DNS_REMOTE)
                .put("strategy", "prefer_ipv4"))
            .put("inbounds", JSONArray().put(
                JSONObject()
                    .put("type", "tun")
                    .put("tag", "tun-in")
                    .put("interface_name", "tun0")
                    .put("address", JSONArray().put("172.19.0.1/30").put("fdfe:dcba:9876::1/126"))
                    .put("mtu", 1500)
                    .put("auto_route", true)
                    .put("strict_route", true)
                    .put("stack", "system")
            ))
            .put("outbounds", JSONArray()
                .put(outbound)
                .put(JSONObject().put("type", "direct").put("tag", TAG_DIRECT)))
            .put("route", JSONObject()
                .put("auto_detect_interface", true)
                .put("default_domain_resolver", TAG_DNS_BOOTSTRAP)
                .put("final", TAG_PROXY))
    }

    private fun requirePrintable(value: String, message: String) {
        require(value.isNotEmpty() && value.none { it < ' ' || it == '\u007f' }) { message }
    }

    private fun parseQuery(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        return try {
            val parsed = LinkedHashMap<String, String>()
            rawQuery.split('&')
                .filter { it.isNotBlank() }
                .forEach { item ->
                    val separator = item.indexOf('=')
                    val key = decode(if (separator >= 0) item.substring(0, separator) else item)
                    val value = decode(if (separator >= 0) item.substring(separator + 1) else "")
                    require(!parsed.containsKey(key)) {
                        "پارامتر تکراری در لینک VLESS: $key"
                    }
                    parsed[key] = value
                }
            parsed
        } catch (error: IllegalArgumentException) {
            // Preserve our own explicit duplicate error; replace URLDecoder noise.
            if (error.message?.startsWith("پارامتر تکراری") == true) throw error
            throw IllegalArgumentException("پارامترهای لینک VLESS معتبر نیستند.")
        }
    }

    private fun decode(value: String): String =
        URLDecoder.decode(value.replace("+", "%2B"), StandardCharsets.UTF_8.name())
}
