package ir.customer.vpn.config

import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * Converts supported share links into a complete sing-box TUN configuration.
 *
 * Conversion is deliberately fail-closed. Unknown parameters, unsupported
 * transports, plaintext credentials, and disabled certificate verification are
 * rejected instead of being silently dropped. ShadowTLS is accepted only in
 * managed JSON configurations because there is no standard ShadowTLS share-link
 * scheme to parse safely.
 */
object SubscriptionConverter {
    fun toSingBoxConfig(servers: List<ServerLink>): String {
        require(servers.isNotEmpty()) { "هیچ سروری برای تبدیل وجود ندارد." }
        var lastError: IllegalArgumentException? = null
        for (server in servers) {
            try {
                val outbound = when (server.protocol) {
                    ProtocolFamily.VLESS -> buildVlessOutbound(server.rawUri)
                    ProtocolFamily.TROJAN -> buildTrojanOutbound(server.rawUri)
                    ProtocolFamily.VMESS -> buildVmessOutbound(server.rawUri)
                    ProtocolFamily.SHADOWSOCKS -> buildShadowsocksOutbound(server.rawUri)
                    else -> throw IllegalArgumentException(
                        "پروتکل ${server.protocol.name} لینک اشتراک در این نسخه پشتیبانی نمی‌شود."
                    )
                }
                return wrapTunnel(outbound).toString()
            } catch (error: IllegalArgumentException) {
                lastError = error
            }
        }
        throw lastError ?: IllegalArgumentException(
            "هیچ لینک قابل تبدیلی از VLESS، Trojan، VMess یا Shadowsocks پیدا نشد."
        )
    }

    internal fun buildConfig(link: String): JSONObject =
        wrapTunnel(buildVlessOutbound(link))

    internal fun buildTrojanConfig(link: String): JSONObject =
        wrapTunnel(buildTrojanOutbound(link))

    internal fun buildVmessConfig(link: String): JSONObject =
        wrapTunnel(buildVmessOutbound(link))

    internal fun buildShadowsocksConfig(link: String): JSONObject =
        wrapTunnel(buildShadowsocksOutbound(link))

    private fun buildVlessOutbound(link: String): JSONObject {
        val uri = runCatching { URI(link) }
            .getOrElse { throw IllegalArgumentException("ساختار لینک VLESS معتبر نیست.") }
        require(uri.scheme.equals("vless", ignoreCase = true)) { "فقط لینک VLESS پذیرفته می‌شود." }
        val uuid = uri.userInfo?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("شناسه UUID در لینک وجود ندارد.")
        require(uuid.matches(UUID_PATTERN)) { "شناسه UUID در لینک معتبر نیست." }
        val host = uri.host?.removeSurrounding("[", "]")?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("آدرس سرور در لینک معتبر نیست.")
        val port = uri.port
        require(port in 1..65535) { "پورت سرور معتبر نیست." }

        val query = parseQuery(uri.rawQuery)
        val unsupportedParameters = query.keys - SUPPORTED_QUERY_PARAMETERS
        require(unsupportedParameters.isEmpty()) {
            "پارامترهای پشتیبانی‌نشده در لینک وجود دارد: ${unsupportedParameters.sorted().joinToString(", ")}"
        }
        val encryption = query["encryption"]
        require(encryption == null || encryption == "none") {
            "پارامتر encryption این لینک پشتیبانی نمی‌شود."
        }

        val flow = query["flow"].orEmpty()
        require(flow.isEmpty() || flow == "xtls-rprx-vision") {
            "جریان VLESS این لینک پشتیبانی نمی‌شود."
        }

        val outbound = JSONObject()
            .put("type", "vless")
            .put("tag", "proxy")
            .put("server", host)
            .put("server_port", port)
            .put("uuid", uuid)
            // Resolve only the proxy endpoint hostname outside the tunnel. Ordinary
            // queries use dns-remote through the proxy, but this bootstrap lookup
            // remains a separate DNS path that the egress policy does not solve.
            .put("domain_resolver", JSONObject()
                .put("server", "dns-bootstrap")
                .put("strategy", "prefer_ipv4"))
        if (flow.isNotEmpty()) outbound.put("flow", flow)

        // VLESS has no encryption of its own. Without TLS or Reality the tunnel
        // payload reaches the endpoint in plaintext, so an absent security value
        // and security=none must fail closed rather than silently downgrade.
        val security = query["security"].orEmpty().lowercase()
        require(security == "tls" || security == "reality") {
            "این لینک VLESS بدون TLS یا Reality رمزنگاری‌شده نیست و پذیرفته نمی‌شود."
        }
        val tls = JSONObject().put("enabled", true)
        query["sni"]?.takeIf { it.isNotBlank() }?.let { tls.put("server_name", it) }
        query["allowInsecure"]?.let {
            require(it.trim().lowercase() in setOf("false", "0")) {
                "اتصال TLS با اعتبارسنجی غیرفعال مجاز نیست؛ allowInsecure باید false یا 0 باشد."
            }
            tls.put("insecure", false)
        }
        query["alpn"]?.takeIf { it.isNotBlank() }?.let { value ->
            tls.put("alpn", JSONArray(value.split(',').map(String::trim).filter(String::isNotEmpty)))
        }
        query["fp"]?.takeIf { it.isNotBlank() }?.let { fingerprint ->
            tls.put("utls", JSONObject().put("enabled", true).put("fingerprint", fingerprint))
        }
        if (security == "reality") {
            val publicKey = query["pbk"]?.takeIf { it.isNotBlank() }
                ?: throw IllegalArgumentException("کلید عمومی Reality (pbk) وجود ندارد.")
            val shortId = query["sid"].orEmpty()
            require(shortId.matches(Regex("[0-9a-fA-F]{0,16}"))) {
                "شناسه کوتاه Reality معتبر نیست."
            }
            require(query["fp"].orEmpty().isNotBlank()) {
                "برای Reality باید fingerprint مشخص شده باشد."
            }
            require(query["sni"].orEmpty().isNotBlank()) {
                "برای Reality باید SNI مشخص شده باشد."
            }
            tls.put("reality", JSONObject()
                .put("enabled", true)
                .put("public_key", requireRealityPublicKey(publicKey))
                .put("short_id", shortId))
        } else {
            require(query["pbk"].isNullOrBlank() && query["sid"].isNullOrBlank()) {
                "پارامترهای Reality با security=tls سازگار نیستند."
            }
        }
        outbound.put("tls", tls)

        val transportType = query["type"].orEmpty().lowercase()
        val headerType = query["headerType"].orEmpty().lowercase()
        require(headerType.isEmpty() || headerType == "none") {
            "لایه HTTP قدیمی VLESS (headerType) پشتیبانی نمی‌شود."
        }
        when (transportType) {
            "", "tcp" -> Unit
            "ws" -> {
                val transport = JSONObject().put("type", "ws")
                val path = query["path"]?.takeIf { it.isNotEmpty() } ?: "/"
                transport.put("path", path)
                query["host"]?.takeIf { it.isNotBlank() }?.let {
                    transport.put("headers", JSONObject().put("Host", it))
                }
                outbound.put("transport", transport)
            }
            "grpc" -> {
                val serviceName = query["serviceName"].orEmpty()
                require(serviceName.isNotBlank()) { "نام سرویس gRPC در لینک وجود ندارد." }
                outbound.put("transport", JSONObject()
                    .put("type", "grpc")
                    .put("service_name", serviceName))
            }
            else -> throw IllegalArgumentException("انتقال $transportType در این نسخه پشتیبانی نمی‌شود.")
        }

        require(!(flow.isNotEmpty() && transportType !in listOf("", "tcp"))) {
            "ترکیب flow و transport در این نسخه پشتیبانی نمی‌شود."
        }

        return outbound
    }

    private fun wrapTunnel(outbound: JSONObject): JSONObject {
        // Bootstrap DNS is used only to resolve a domain-valued proxy endpoint.
        // The regular DoH resolver is explicitly carried by the proxy outbound,
        // so ordinary device DNS uses the proxied resolver. Bootstrap endpoint
        // resolution remains a separate residual DNS path; the egress validator
        // does not claim to eliminate DNS leaks.
        val bootstrapDnsServer = JSONObject()
            .put("type", "https")
            .put("tag", "dns-bootstrap")
            .put("server", "1.1.1.1")
            .put("server_port", 443)
            .put("path", "/dns-query")
            .put("tls", JSONObject()
                .put("enabled", true)
                .put("server_name", "cloudflare-dns.com"))
        val dnsServer = JSONObject()
            .put("type", "https")
            .put("tag", "dns-remote")
            .put("server", "1.1.1.1")
            .put("server_port", 443)
            .put("path", "/dns-query")
            .put("tls", JSONObject()
                .put("enabled", true)
                .put("server_name", "cloudflare-dns.com"))
            .put("detour", "proxy")

        return JSONObject()
            .put("log", JSONObject().put("level", "warn"))
            .put("dns", JSONObject()
                .put("servers", JSONArray().put(bootstrapDnsServer).put(dnsServer))
                .put("final", "dns-remote")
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
                .put(JSONObject().put("type", "direct").put("tag", "direct")))
            .put("route", JSONObject()
                // Intercept DNS packets arriving from the TUN and hand them to
                // sing-box's DNS module instead of routing raw DNS to the network.
                .put("rules", JSONArray().put(
                    JSONObject()
                        .put("protocol", "dns")
                        .put("action", "hijack-dns")
                ))
                // sing-box 1.14 rejects any dial field without a resolver unless
                // this global fallback exists. It must use the direct bootstrap
                // server, not dns-remote, or resolving the proxy endpoint would
                // loop back through the proxy it is trying to reach.
                .put("default_domain_resolver", "dns-bootstrap")
                .put("auto_detect_interface", true)
                .put("final", "proxy"))
    }

    private fun buildTrojanOutbound(link: String): JSONObject {
        val uri = parseUri(link)
        require(uri.scheme.equals("trojan", ignoreCase = true)) { "فقط لینک Trojan پذیرفته می‌شود." }
        val password = uri.userInfo?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("رمز عبور Trojan در لینک وجود ندارد.")
        require(password.length <= 255 && password.none { it.isISOControl() }) {
            "رمز عبور Trojan معتبر نیست."
        }
        val (host, port) = endpointOf(uri)
        val query = parseQuery(uri.rawQuery)
        val unsupported = query.keys - TROJAN_QUERY_PARAMETERS
        require(unsupported.isEmpty()) {
            "پارامترهای پشتیبانی‌نشده در لینک وجود دارد: ${unsupported.sorted().joinToString(", ")}"
        }
        // Trojan is TLS by convention. An omitted security parameter keeps TLS
        // enabled; an explicit non-TLS value is rejected instead of downgrading.
        val security = query["security"].orEmpty().lowercase()
        require(security.isEmpty() || security == "tls") {
            "لینک Trojan بدون TLS پذیرفته نمی‌شود."
        }
        val tls = JSONObject().put("enabled", true)
        applyCommonTlsOptions(tls, query)
        query["sni"]?.takeIf { it.isNotBlank() }?.let { tls.put("server_name", it) }
            ?: tls.put("server_name", host)
        val outbound = baseOutbound("trojan", host, port)
            .put("password", password)
            .put("tls", tls)
        applyTransport(
            outbound = outbound,
            transportType = query["type"].orEmpty().lowercase(),
            headerType = query["headerType"].orEmpty().lowercase(),
            path = query["path"],
            host = query["host"],
            serviceName = query["serviceName"],
            flowPresent = false,
        )
        return outbound
    }

    private fun buildVmessOutbound(link: String): JSONObject {
        require(link.startsWith("vmess://", ignoreCase = true)) { "ساختار لینک VMess معتبر نیست." }
        val payload = link.substring(link.indexOf("://") + 3).substringBefore('#')
        val json = decodeBase64Text(payload)
        require(JsonDuplicateKeyScanner.hasUniqueKeys(json)) {
            "JSON لینک VMess دارای کلید تکراری یا ساختار مبهم است."
        }
        val item = runCatching { JSONObject(json) }
            .getOrElse { throw IllegalArgumentException("ساختار JSON لینک VMess معتبر نیست.") }
        val unknown = item.keys().asSequence().filterNot { it in VMESS_JSON_KEYS }.toList()
        require(unknown.isEmpty()) {
            "فیلدهای پشتیبانی‌نشده در لینک VMess وجود دارد: ${unknown.sorted().joinToString(", ")}"
        }
        val version = item.optString("v").trim()
        require(version.isEmpty() || version == "2") { "نسخه لینک VMess پشتیبانی نمی‌شود." }

        val host = item.optString("add").trim().removeSurrounding("[", "]")
        require(host.isNotBlank()) { "آدرس سرور VMess معتبر نیست." }
        val port = parsePortValue(item.opt("port"))
        val uuid = item.optString("id").trim()
        require(uuid.matches(UUID_PATTERN)) { "شناسه UUID در لینک VMess معتبر نیست." }
        val alterId = parseNonNegativeInt(item.opt("aid"), 65_535, "alterId")
        val security = item.optString("scy", "auto").trim().lowercase()
        require(security in VMESS_SECURITY) { "روش رمزنگاری VMess پشتیبانی نمی‌شود." }
        val tlsMode = item.optString("tls").trim().lowercase()
        require(tlsMode.isEmpty() || tlsMode == "tls") { "حالت TLS در لینک VMess پشتیبانی نمی‌شود." }
        val tlsEnabled = tlsMode == "tls"
        require(!(security in PLAINTEXT_VMESS_SECURITY && !tlsEnabled)) {
            "VMess بدون TLS و با رمزنگاری none/zero پذیرفته نمی‌شود."
        }
        require(!optBoolean(item, "allowInsecure", false) &&
            !optBoolean(item, "skip-cert-verify", false)) {
            "اتصال TLS با اعتبارسنجی غیرفعال مجاز نیست."
        }

        val headerType = item.optString("type", "none").trim().lowercase()
        require(headerType.isEmpty() || headerType == "none") {
            "لایه HTTP قدیمی VMess پشتیبانی نمی‌شود."
        }
        val outbound = baseOutbound("vmess", host, port)
            .put("uuid", uuid)
            .put("security", security)
            .put("alter_id", alterId)
        if (tlsEnabled) {
            val tls = JSONObject().put("enabled", true)
            val sni = item.optString("sni").trim()
            tls.put("server_name", sni.ifBlank { host })
            applyAlpn(tls, item.opt("alpn"))
            item.optString("fp").trim().takeIf { it.isNotEmpty() }?.let { fingerprint ->
                tls.put("utls", JSONObject().put("enabled", true).put("fingerprint", fingerprint))
            }
            outbound.put("tls", tls)
        }
        applyTransport(
            outbound = outbound,
            transportType = item.optString("net", "tcp").trim().lowercase(),
            headerType = "",
            path = item.optString("path").takeIf { it.isNotEmpty() },
            host = item.optString("host").takeIf { it.isNotEmpty() },
            serviceName = item.optString("path").takeIf { it.isNotEmpty() },
            flowPresent = false,
        )
        return outbound
    }

    private fun buildShadowsocksOutbound(link: String): JSONObject {
        val uri = parseUri(link)
        require(uri.scheme.equals("ss", ignoreCase = true) ||
            uri.scheme.equals("shadowsocks", ignoreCase = true)
        ) { "فقط لینک Shadowsocks پذیرفته می‌شود." }
        val query = parseQuery(uri.rawQuery)
        require(query.keys.all { it == "plugin" }) {
            "پارامترهای پشتیبانی‌نشده در لینک Shadowsocks وجود دارد."
        }
        require(query["plugin"].isNullOrBlank()) {
            "افزونه‌های Shadowsocks در این نسخه پشتیبانی نمی‌شوند."
        }

        val method: String
        val password: String
        val host: String
        val port: Int
        if (uri.host != null) {
            val credentials = decodeShadowsocksUserInfo(uri.userInfo.orEmpty())
            val separator = credentials.indexOf(':')
            require(separator > 0) { "اطلاعات ورود Shadowsocks معتبر نیست." }
            method = credentials.substring(0, separator).trim().lowercase()
            password = credentials.substring(separator + 1)
            host = uri.host.removeSurrounding("[", "]")
            port = uri.port
        } else {
            // Legacy ss://base64(method:password@host:port) form.
            val authority = link.substringAfter("://").substringBefore('#').substringBefore('?')
            val decoded = decodeBase64Text(authority)
            val at = decoded.lastIndexOf('@')
            require(at > 0) { "ساختار لینک Shadowsocks معتبر نیست." }
            val credentials = decoded.substring(0, at)
            val endpoint = decoded.substring(at + 1)
            val separator = credentials.indexOf(':')
            require(separator > 0) { "اطلاعات ورود Shadowsocks معتبر نیست." }
            method = credentials.substring(0, separator).trim().lowercase()
            password = credentials.substring(separator + 1)
            val (legacyHost, legacyPort) = parseHostPort(endpoint)
            host = legacyHost
            port = legacyPort
        }
        require(method in SHADOWSOCKS_METHODS) { "روش رمزنگاری Shadowsocks پشتیبانی نمی‌شود." }
        require(password.isNotBlank()) { "رمز عبور Shadowsocks خالی است." }
        require(host.isNotBlank()) { "آدرس سرور Shadowsocks معتبر نیست." }
        require(port in 1..65535) { "پورت سرور Shadowsocks معتبر نیست." }
        return baseOutbound("shadowsocks", host, port)
            .put("method", method)
            .put("password", password)
    }

    private fun baseOutbound(type: String, host: String, port: Int): JSONObject =
        JSONObject()
            .put("type", type)
            .put("tag", "proxy")
            .put("server", host)
            .put("server_port", port)
            // Resolve only the proxy endpoint hostname outside the tunnel.
            .put("domain_resolver", JSONObject()
                .put("server", "dns-bootstrap")
                .put("strategy", "prefer_ipv4"))

    private fun applyCommonTlsOptions(tls: JSONObject, query: Map<String, String>) {
        query["sni"]?.takeIf { it.isNotBlank() }?.let { tls.put("server_name", it) }
        query["allowInsecure"]?.let {
            require(it.trim().lowercase() in setOf("false", "0")) {
                "اتصال TLS با اعتبارسنجی غیرفعال مجاز نیست؛ allowInsecure باید false یا 0 باشد."
            }
            tls.put("insecure", false)
        }
        query["alpn"]?.takeIf { it.isNotBlank() }?.let { value ->
            tls.put("alpn", JSONArray(value.split(',').map(String::trim).filter(String::isNotEmpty)))
        }
        query["fp"]?.takeIf { it.isNotBlank() }?.let { fingerprint ->
            tls.put("utls", JSONObject().put("enabled", true).put("fingerprint", fingerprint))
        }
    }

    private fun applyTransport(
        outbound: JSONObject,
        transportType: String,
        headerType: String,
        path: String?,
        host: String?,
        serviceName: String?,
        flowPresent: Boolean,
    ) {
        require(headerType.isEmpty() || headerType == "none") {
            "لایه HTTP قدیمی (headerType) پشتیبانی نمی‌شود."
        }
        when (transportType) {
            "", "tcp" -> Unit
            "ws" -> {
                val transport = JSONObject().put("type", "ws")
                transport.put("path", path?.takeIf { it.isNotEmpty() } ?: "/")
                host?.takeIf { it.isNotBlank() }?.let {
                    transport.put("headers", JSONObject().put("Host", it))
                }
                outbound.put("transport", transport)
            }
            "grpc" -> {
                val name = serviceName.orEmpty()
                require(name.isNotBlank()) { "نام سرویس gRPC در لینک وجود ندارد." }
                outbound.put("transport", JSONObject()
                    .put("type", "grpc")
                    .put("service_name", name))
            }
            else -> throw IllegalArgumentException("انتقال $transportType در این نسخه پشتیبانی نمی‌شود.")
        }
        require(!(flowPresent && transportType !in listOf("", "tcp"))) {
            "ترکیب flow و transport در این نسخه پشتیبانی نمی‌شود."
        }
    }

    private fun parseUri(link: String): URI =
        runCatching { URI(link) }
            .getOrElse { throw IllegalArgumentException("ساختار لینک معتبر نیست.") }

    private fun endpointOf(uri: URI): Pair<String, Int> {
        val host = uri.host?.removeSurrounding("[", "]")?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("آدرس سرور در لینک معتبر نیست.")
        val port = uri.port
        require(port in 1..65535) { "پورت سرور معتبر نیست." }
        return host to port
    }

    private fun parseHostPort(value: String): Pair<String, Int> {
        val text = value.trim()
        if (text.startsWith("[")) {
            val end = text.indexOf(']')
            require(end > 0 && end + 1 < text.length && text[end + 1] == ':') {
                "آدرس سرور در لینک معتبر نیست."
            }
            val host = text.substring(1, end)
            val port = text.substring(end + 2).toIntOrNull()
            require(port != null && port in 1..65535) { "پورت سرور معتبر نیست." }
            return host to port
        }
        val separator = text.lastIndexOf(':')
        require(separator > 0 && separator < text.length - 1) {
            "آدرس سرور در لینک معتبر نیست."
        }
        val host = text.substring(0, separator)
        val port = text.substring(separator + 1).toIntOrNull()
        require(port != null && port in 1..65535) { "پورت سرور معتبر نیست." }
        return host to port
    }

    private fun parsePortValue(value: Any?): Int {
        val port = when (value) {
            is Number -> value.toInt()
            is String -> value.trim().toIntOrNull()
            else -> null
        }
        require(port != null && port in 1..65535) { "پورت سرور VMess معتبر نیست." }
        return port
    }

    private fun parseNonNegativeInt(value: Any?, max: Int, label: String): Int {
        val parsed = when (value) {
            null -> 0
            is Number -> value.toInt()
            is String -> value.trim().ifEmpty { "0" }.toIntOrNull()
            else -> null
        }
        require(parsed != null && parsed in 0..max) { "$label در لینک VMess معتبر نیست." }
        return parsed
    }

    private fun optBoolean(item: JSONObject, name: String, default: Boolean): Boolean {
        if (!item.has(name) || item.isNull(name)) return default
        return when (val value = item.get(name)) {
            is Boolean -> value
            is Number -> value.toInt() != 0
            is String -> value.trim().lowercase() in setOf("true", "1", "yes")
            else -> throw IllegalArgumentException("$name در لینک VMess معتبر نیست.")
        }
    }

    private fun applyAlpn(tls: JSONObject, value: Any?) {
        val protocols = when (value) {
            null -> emptyList()
            is JSONArray -> (0 until value.length()).mapNotNull { index ->
                value.optString(index).trim().takeIf { it.isNotEmpty() }
            }
            is String -> value.split(',').map(String::trim).filter(String::isNotEmpty)
            else -> throw IllegalArgumentException("فهرست ALPN در لینک VMess معتبر نیست.")
        }
        if (protocols.isNotEmpty()) tls.put("alpn", JSONArray(protocols))
    }

    private fun decodeShadowsocksUserInfo(value: String): String {
        val decoded = decode(value)
        if (decoded.contains(':')) return decoded
        return decodeBase64Text(value)
    }

    private fun decodeBase64Text(value: String): String {
        val compact = value.filterNot(Char::isWhitespace)
        require(compact.isNotEmpty() && compact.length <= MAX_BASE64_CHARS) {
            "محتوای Base64 در لینک معتبر نیست."
        }
        val decoders = listOf(
            runCatching { Base64.getUrlDecoder() }.getOrNull(),
            runCatching { Base64.getDecoder() }.getOrNull(),
            runCatching { Base64.getMimeDecoder() }.getOrNull()
        )
        for (decoder in decoders) {
            if (decoder == null) continue
            val text = runCatching {
                String(decoder.decode(compact), StandardCharsets.UTF_8)
            }.getOrNull() ?: continue
            val printableRatio = text.count { it == '\n' || it == '\r' || it == '\t' || it >= ' ' }
                .toDouble() / text.length.coerceAtLeast(1)
            if (printableRatio > 0.95) return text
        }
        throw IllegalArgumentException("محتوای Base64 در لینک معتبر نیست.")
    }

    private fun requireRealityPublicKey(value: String): String {
        val compact = value.trim().trimEnd('=')
        require(compact.matches(Regex("[A-Za-z0-9_-]{43}"))) {
            "کلید عمومی Reality (pbk) معتبر نیست."
        }
        val decoded = runCatching { Base64.getUrlDecoder().decode(compact + "=") }.getOrNull()
        require(decoded != null && decoded.size == 32) {
            "کلید عمومی Reality (pbk) معتبر نیست."
        }
        return value
    }

    private fun parseQuery(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val parameters = linkedMapOf<String, String>()
        rawQuery.split('&').filter { it.isNotBlank() }.forEach { item ->
            val separator = item.indexOf('=')
            val key = decode(if (separator >= 0) item.substring(0, separator) else item)
            val value = decode(if (separator >= 0) item.substring(separator + 1) else "")
            require(key.isNotBlank()) { "نام پارامتر لینک خالی است." }
            require(!parameters.containsKey(key)) { "پارامتر تکراری در لینک وجود دارد: $key" }
            parameters[key] = value
        }
        return parameters
    }

    private fun decode(value: String): String = try {
        URLDecoder.decode(value.replace("+", "%2B"), StandardCharsets.UTF_8.name())
    } catch (_: IllegalArgumentException) {
        throw IllegalArgumentException("رمزگذاری یکی از پارامترهای لینک معتبر نیست.")
    }

    private val UUID_PATTERN = Regex(
        "(?i)[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
    )
    private val SUPPORTED_QUERY_PARAMETERS = setOf(
        "encryption", "flow", "security", "sni", "allowInsecure", "alpn", "fp",
        "pbk", "sid", "type", "headerType", "path", "host", "serviceName"
    )
    private val TROJAN_QUERY_PARAMETERS = setOf(
        "security", "sni", "allowInsecure", "alpn", "fp",
        "type", "headerType", "path", "host", "serviceName"
    )
    private val VMESS_JSON_KEYS = setOf(
        "v", "ps", "add", "port", "id", "aid", "scy", "net", "type", "host",
        "path", "tls", "sni", "alpn", "fp", "allowInsecure", "skip-cert-verify"
    )
    private val VMESS_SECURITY = setOf("auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305")
    private val PLAINTEXT_VMESS_SECURITY = setOf("none", "zero")
    private val SHADOWSOCKS_METHODS = setOf(
        "aes-128-gcm",
        "aes-192-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305"
    )
    private const val MAX_BASE64_CHARS = 512 * 1024
}
