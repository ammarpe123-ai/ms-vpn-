package ir.customer.vpn.config

import java.net.InetAddress
import org.json.JSONArray
import org.json.JSONObject

/**
 * Conservative payload-egress policy for sing-box 1.14.4 configurations.
 *
 * The policy answers one question: can any tunneled payload leave through a path other
 * than an encrypted proxy or VPN endpoint? It validates the actual 1.14.4 routing model:
 * `route.final` defaults to the first outbound, selectors/urltests may choose any member
 * (including from the cache file or Clash API), `detour` is only a transport path, and
 * endpoints participate in routing like outbounds.
 *
 * [requireEncryptedTunnel] deliberately does not decide whether DNS is safe. Use
 * [requireSecureDns] for a config that contains a TUN inbound. That check is narrow and
 * fail-closed, but it is not a proof that every DNS path is covered: direct bootstrap
 * resolution of proxy/DNS-server hostnames, Android Private DNS, split-tunnel package
 * exclusions, and any unmodelled platform behavior remain residual paths. See
 * `README.md` for the documented leak paths.
 */
object SingBoxConfigSecurityValidator {
    fun requireEncryptedTunnel(config: String) {
        requireEncryptedTunnel(parseRoot(config))
    }

    fun requireEncryptedTunnel(root: JSONObject) {
        Policy(root).validate()
    }

    /**
     * Enforces a fail-closed DNS policy for configs that declare a TUN inbound.
     *
     * The policy is intentionally narrow and follows the sing-box 1.14.4 source:
     *
     * - With no `dns` block, or with no servers, sing-box falls back to its implicit
     *   `local` server, which resolves through the platform/system resolver. Reject.
     * - `local`, `dhcp`, and `mdns` servers are platform/link-local egress. Reject them
     *   whenever they can answer a query.
     * - `udp`/`tcp`/`tls`/`https`/`quic`/`h3` servers use a direct dialer unless a
     *   `detour` is set. Require a detour whose target is a secure egress or a block.
     * - `tailscale`/`openconnect`/`openvpn` servers are allowed only when they reference
     *   the matching secure endpoint type.
     * - `hosts` and `fakeip` do not egress and are allowed.
     * - `dns.final` (or the first server) and every server referenced by a `route` or
     *   `evaluate` DNS rule must pass the rules above.
     * - A TUN inbound must set `auto_route`, must not disable `dns_mode`, and must have a
     *   usable address. An explicit `dns_address` must be inside the TUN interface
     *   prefixes; otherwise Android could route DNS outside the TUN.
     *
     * Servers referenced only as `domain_resolver`/`default_domain_resolver` bootstrap
     * resolvers are allowed to dial directly because sing-box needs them before the
     * tunnel exists. That is a documented residual leak of endpoint hostnames, not a
     * claim that DNS is completely protected.
     */
    fun requireSecureDns(config: String) {
        requireSecureDns(parseRoot(config))
    }

    fun requireSecureDns(root: JSONObject) {
        Policy(root).validateSecureDns()
    }

    private fun parseRoot(config: String): JSONObject {
        if (!JsonDuplicateKeyScanner.hasUniqueKeys(config)) {
            throw IllegalArgumentException("ساختار پیکربندی sing-box مبهم یا نامعتبر است.")
        }
        return try {
            JSONObject(config)
        } catch (_: Exception) {
            throw IllegalArgumentException("ساختار پیکربندی sing-box معتبر نیست.")
        }
    }

    private enum class Egress { SECURE, BLOCK, UNSAFE, NOT_EGRESS }

    private data class Node(
        val tag: String,
        val type: String,
        val json: JSONObject,
        val endpoint: Boolean,
    )

    private class Policy(private val root: JSONObject) {
        private val nodes = LinkedHashMap<String, Node>()
        private val outbounds = LinkedHashMap<String, Node>()
        private val endpoints = LinkedHashMap<String, Node>()
        private val safety = HashMap<String, Egress>()
        private val visiting = HashSet<String>()
        private val dnsTags = LinkedHashMap<String, JSONObject>()

        fun validate() {
            readNodes()
            validateNodeSecurity()
            validateDns()
            validateRoute()
            validateDependencyCycles()
            validateCrossDnsProxyCycles()
        }

        fun validateSecureDns() {
            readNodes()
            validateNodeSecurity()
            validateDns()
            validateRoute()
            // This policy is scoped to the Android TUN path. A config without a TUN
            // inbound cannot be started by CustomerVpnService, so DNS enforcement is
            // not claimed for it.
            if (!validateTunDnsRouting()) return
            validateDnsEgress()
            validateDependencyCycles()
            validateCrossDnsProxyCycles()
        }

        private fun readNodes() {
            optionalArray(root, "outbounds")?.let { array ->
                for (index in 0 until array.length()) {
                    val entry = array.optJSONObject(index) ?: throw invalid()
                    val node = readNode(entry, endpoint = false)
                    outbounds[node.tag] = node
                }
            }
            optionalArray(root, "endpoints")?.let { array ->
                for (index in 0 until array.length()) {
                    val entry = array.optJSONObject(index) ?: throw invalid()
                    val node = readNode(entry, endpoint = true)
                    endpoints[node.tag] = node
                }
            }
        }

        private fun readNode(entry: JSONObject, endpoint: Boolean): Node {
            val typeValue = entry.opt("type")
            if (typeValue !is String || typeValue.isBlank()) throw invalid()
            val tagValue = entry.opt("tag")
            if (tagValue !is String || tagValue.isBlank()) throw invalid()
            if (!endpoint && entry.has("tls")) {
                val tls = entry.optJSONObject("tls") ?: throw invalid()
                if (tls.has("enabled") && tls.opt("enabled") !is Boolean) throw invalid()
            }
            val node = Node(tagValue, typeValue.lowercase(), entry, endpoint)
            if (nodes.put(tagValue, node) != null) throw invalid()
            return node
        }

        private fun optionalArray(parent: JSONObject, name: String): JSONArray? {
            if (!parent.has(name)) return null
            val value = parent.opt(name)
            if (value == JSONObject.NULL) return null
            return value as? JSONArray ?: throw invalid()
        }

        private fun validateNodeSecurity() {
            for (node in outbounds.values) safetyOf(node)
            for (node in endpoints.values) safetyOf(node)
        }

        private fun safetyOf(node: Node): Egress {
            safety[node.tag]?.let { return it }
            if (!visiting.add(node.tag)) throw invalid()
            val result = when {
                node.endpoint -> endpointSafety(node)
                node.type == "direct" -> Egress.UNSAFE
                node.type == "block" -> Egress.BLOCK
                node.type == "shadowtls" -> {
                    requireTls(node)
                    Egress.NOT_EGRESS
                }
                node.type == "selector" || node.type == "urltest" -> groupSafety(node)
                node.type == "http" -> if (tlsEnabled(node)) Egress.SECURE else Egress.UNSAFE
                node.type == "socks" -> Egress.UNSAFE
                node.type == "vless" || node.type == "trojan" ->
                    if (tlsEnabled(node)) Egress.SECURE else Egress.UNSAFE
                node.type == "vmess" -> validateVmess(node)
                node.type == "shadowsocks" -> validateShadowsocks(node)
                node.type in TLS_REQUIRED_OUTBOUNDS -> {
                    requireTls(node)
                    Egress.SECURE
                }
                node.type in ENCRYPTED_OUTBOUNDS -> Egress.SECURE
                else -> throw invalid()
            }
            visiting.remove(node.tag)
            safety[node.tag] = result
            return result
        }

        private fun endpointSafety(node: Node): Egress {
            return when (node.type) {
                "wireguard", "tailscale" -> Egress.SECURE
                "openconnect" -> {
                    validateOpenConnect(node)
                    Egress.SECURE
                }
                "openvpn-client" -> {
                    validateOpenVpnClient(node)
                    Egress.SECURE
                }
                else -> throw invalid()
            }
        }

        private fun groupSafety(node: Node): Egress {
            val members = node.json.opt("outbounds")
            if (members !is JSONArray || members.length() == 0) throw invalid()
            val memberTags = ArrayList<String>(members.length())
            for (index in 0 until members.length()) {
                val tag = members.opt(index)
                if (tag !is String || tag.isBlank()) throw invalid()
                if (memberTags.contains(tag)) throw invalid()
                memberTags.add(tag)
            }
            val defaultValue = node.json.opt("default")
            if (defaultValue != null && defaultValue != JSONObject.NULL) {
                if (defaultValue !is String) throw invalid()
                if (defaultValue.isNotEmpty() && !memberTags.contains(defaultValue)) {
                    throw invalid()
                }
            }
            var allBlock = true
            for (tag in memberTags) {
                val member = nodes[tag] ?: throw invalid()
                when (safetyOf(member)) {
                    Egress.SECURE -> allBlock = false
                    Egress.BLOCK -> Unit
                    else -> throw invalid()
                }
            }
            return if (allBlock) Egress.BLOCK else Egress.SECURE
        }

        private fun validateVmess(node: Node): Egress {
            val securityValue = node.json.opt("security")
            val security = when {
                securityValue == null || securityValue == JSONObject.NULL -> "auto"
                securityValue is String -> securityValue.lowercase()
                else -> throw invalid()
            }
            // aes-128-cfb is VMess's legacy unauthenticated stream cipher.
            if (security !in VMESS_SECURITY) throw invalid()
            val tlsOn = tlsEnabled(node)
            return if (security in PLAINTEXT_VMESS_SECURITY && !tlsOn) {
                Egress.UNSAFE
            } else {
                Egress.SECURE
            }
        }

        private fun validateShadowsocks(node: Node): Egress {
            val methodValue = node.json.opt("method")
            if (methodValue !is String || methodValue.isBlank()) throw invalid()
            val method = methodValue.lowercase()
            if (method == "none") return Egress.UNSAFE
            if (method !in SHADOWSOCKS_METHODS) throw invalid()
            return Egress.SECURE
        }

        private fun validateOpenVpnClient(node: Node) {
            val modeValue = node.json.opt("mode")
            val mode = when {
                modeValue == null || modeValue == JSONObject.NULL -> "tls"
                modeValue is String -> modeValue.lowercase()
                else -> throw invalid()
            }
            when (mode) {
                "tls" -> {
                    val tls = node.json.optJSONObject("tls") ?: throw invalid()
                    validateTlsOptions(tls)
                    rejectInsecureOpenVpnCertificateProfile(tls)
                    if (hasNonEmptyList(node.json, "static_key")) throw invalid()
                    if (hasNonEmptyString(node.json, "static_key_path")) throw invalid()
                    if (hasNonEmptyString(node.json, "key_direction")) throw invalid()
                    validateOpenVpnDataCipher(stringOption(node.json, "cipher"))
                    stringListOption(node.json, "data_ciphers")?.forEach {
                        validateOpenVpnDataCipher(it)
                    }
                    validateOpenVpnDataCipher(
                        stringOption(node.json, "data_ciphers_fallback")
                    )
                    validateOpenVpnAuth(node.json)
                }
                "static_key" -> {
                    if (node.json.has("tls") && node.json.opt("tls") != JSONObject.NULL) throw invalid()
                    if (hasNonEmptyList(node.json, "data_ciphers")) throw invalid()
                    if (hasNonEmptyString(node.json, "data_ciphers_fallback")) throw invalid()
                    val hasKey = hasNonEmptyList(node.json, "static_key") ||
                        hasNonEmptyString(node.json, "static_key_path")
                    if (!hasKey) throw invalid()
                    val cipher = stringOption(node.json, "cipher")
                    if (cipher == null || cipher.isBlank() ||
                        cipher.uppercase() !in OPENVPN_STATIC_KEY_CIPHERS
                    ) {
                        throw invalid()
                    }
                    validateOpenVpnAuth(node.json)
                }
                else -> throw invalid()
            }
        }

        private fun validateOpenVpnDataCipher(value: String?) {
            if (value == null || value.isBlank()) return
            if (value.uppercase() !in OPENVPN_AEAD_CIPHERS) throw invalid()
        }

        private fun rejectInsecureOpenVpnCertificateProfile(tls: JSONObject) {
            val profile = stringOption(tls, "certificate_profile") ?: return
            if (profile.isBlank()) return
            if (profile.lowercase() == "insecure") throw invalid()
        }

        private fun validateOpenVpnAuth(container: JSONObject) {
            val auth = stringOption(container, "auth") ?: return
            if (auth.isBlank()) return
            if (auth.uppercase() !in OPENVPN_AUTH_DIGESTS) throw invalid()
        }

        private fun validateOpenConnect(node: Node) {
            if (booleanOption(node.json, "allow_insecure_crypto", false)) throw invalid()
            if (!node.json.has("tls")) return
            val tls = node.json.optJSONObject("tls") ?: throw invalid()
            validateTlsOptions(tls)
        }

        private fun hasNonEmptyList(container: JSONObject, name: String): Boolean {
            if (!container.has(name)) return false
            val value = container.opt(name)
            if (value == JSONObject.NULL) return false
            val array = value as? JSONArray ?: throw invalid()
            return array.length() > 0
        }

        private fun hasNonEmptyString(container: JSONObject, name: String): Boolean {
            if (!container.has(name)) return false
            val value = container.opt(name)
            if (value == JSONObject.NULL) return false
            val text = value as? String ?: throw invalid()
            return text.isNotEmpty()
        }

        private fun stringOption(container: JSONObject, name: String): String? {
            if (!container.has(name)) return null
            val value = container.opt(name)
            if (value == JSONObject.NULL) return null
            return value as? String ?: throw invalid()
        }

        private fun stringListOption(container: JSONObject, name: String): List<String>? {
            if (!container.has(name)) return null
            val value = container.opt(name)
            if (value == JSONObject.NULL) return null
            val array = value as? JSONArray ?: throw invalid()
            val result = ArrayList<String>(array.length())
            for (index in 0 until array.length()) {
                val item = array.opt(index)
                if (item !is String || item.isBlank()) throw invalid()
                result.add(item)
            }
            return result
        }

        private fun booleanOption(container: JSONObject, name: String, default: Boolean): Boolean {
            if (!container.has(name)) return default
            val value = container.opt(name)
            if (value == JSONObject.NULL) return default
            return value as? Boolean ?: throw invalid()
        }

        private fun tlsEnabled(node: Node): Boolean {
            if (!node.json.has("tls")) return false
            val tls = node.json.optJSONObject("tls") ?: throw invalid()
            if (!tls.has("enabled")) return false
            val enabled = tls.opt("enabled")
            if (enabled !is Boolean) throw invalid()
            if (enabled) validateTlsOptions(tls)
            return enabled
        }

        private fun validateTlsOptions(tls: JSONObject) {
            if (tls.has("insecure")) {
                val insecure = tls.opt("insecure")
                if (insecure !is Boolean) throw invalid()
                if (insecure) throw invalid()
            }
            validateTlsVersion(tls, "min_version")
            validateTlsVersion(tls, "max_version")
            val profile = stringOption(tls, "certificate_profile") ?: return
            if (profile.isNotBlank() && profile.lowercase() == "insecure") throw invalid()
        }

        private fun validateTlsVersion(tls: JSONObject, name: String) {
            val version = stringOption(tls, name) ?: return
            if (version.isBlank()) return
            if (version.lowercase() !in TLS_SAFE_VERSIONS) throw invalid()
        }

        private fun requireTls(node: Node) {
            if (!tlsEnabled(node)) throw invalid()
        }

        private fun validateRoute() {
            val routeValue = root.opt("route")
            if (routeValue != null && routeValue != JSONObject.NULL && routeValue !is JSONObject) {
                throw invalid()
            }
            val route = routeValue as? JSONObject
            val finalValue = route?.opt("final")
            val finalTag = when {
                finalValue == null || finalValue == JSONObject.NULL -> null
                finalValue is String -> finalValue.ifEmpty { null }
                else -> throw invalid()
            }
            validateFinal(finalTag)
            if (route == null) return
            val rulesValue = route.opt("rules")
            if (rulesValue != null && rulesValue != JSONObject.NULL) {
                if (rulesValue !is JSONArray) throw invalid()
                for (index in 0 until rulesValue.length()) {
                    val rule = rulesValue.optJSONObject(index) ?: throw invalid()
                    validateRule(rule, nested = false)
                }
            }
            validateDownloadDetour(route.optJSONObject("geoip"), "download_detour")
            validateDownloadDetour(route.optJSONObject("geosite"), "download_detour")
        }

        private fun validateFinal(tag: String?) {
            val target = if (tag != null) {
                nodes[tag] ?: throw invalid()
            } else {
                outbounds.values.firstOrNull() ?: throw invalid()
            }
            requireEgressAllowed(target)
        }

        private fun requireEgressAllowed(node: Node) {
            when (safetyOf(node)) {
                Egress.SECURE, Egress.BLOCK -> Unit
                else -> throw invalid()
            }
        }

        private fun validateRule(rule: JSONObject, nested: Boolean) {
            val typeValue = rule.opt("type")
            val type = when {
                typeValue == null || typeValue == JSONObject.NULL -> "default"
                typeValue is String -> typeValue.lowercase().ifEmpty { "default" }
                else -> throw invalid()
            }
            when (type) {
                "default" -> Unit
                "logical" -> {
                    val mode = rule.opt("mode")
                    if (mode !is String || mode.lowercase() !in LOGICAL_MODES) throw invalid()
                    val children = rule.opt("rules")
                    if (children !is JSONArray || children.length() == 0) throw invalid()
                    for (index in 0 until children.length()) {
                        val child = children.optJSONObject(index) ?: throw invalid()
                        validateRule(child, nested = true)
                    }
                }
                else -> throw invalid()
            }
            if (nested) {
                if (rule.has("action") || rule.has("outbound")) throw invalid()
                return
            }
            val actionValue = rule.opt("action")
            val action = when {
                actionValue == null || actionValue == JSONObject.NULL -> "route"
                actionValue is String -> actionValue.lowercase().ifEmpty { "route" }
                else -> throw invalid()
            }
            val outboundValue = rule.opt("outbound")
            val outboundTag = when {
                outboundValue == null || outboundValue == JSONObject.NULL -> null
                outboundValue is String -> outboundValue
                else -> throw invalid()
            }
            when (action) {
                "route" -> {
                    if (outboundTag.isNullOrBlank()) throw invalid()
                    requireEgressAllowed(nodes[outboundTag] ?: throw invalid())
                }
                "bypass" -> {
                    if (outboundTag != null && outboundTag.isNotEmpty()) {
                        requireEgressAllowed(nodes[outboundTag] ?: throw invalid())
                    }
                }
                "route-options", "reject", "hijack-dns", "sniff", "resolve" -> {
                    if (outboundTag != null && outboundTag.isNotEmpty()) {
                        requireEgressAllowed(nodes[outboundTag] ?: throw invalid())
                    }
                    if (action == "resolve") validateDnsServerField(rule)
                }
                else -> throw invalid()
            }
        }

        private fun validateDownloadDetour(container: JSONObject?, field: String) {
            if (container == null) return
            val value = container.opt(field)
            if (value == null || value == JSONObject.NULL) return
            if (value !is String) throw invalid()
            if (value.isNotEmpty()) {
                val target = nodes[value] ?: throw invalid()
                requireEgressAllowed(target)
            }
        }

        private fun validateDns() {
            val dnsValue = root.opt("dns")
            if (dnsValue == null || dnsValue == JSONObject.NULL) {
                validateNodeDomainResolvers()
                validateDefaultDomainResolver()
                return
            }
            if (dnsValue !is JSONObject) throw invalid()
            val serversValue = dnsValue.opt("servers")
            if (serversValue != null && serversValue != JSONObject.NULL) {
                if (serversValue !is JSONArray) throw invalid()
                for (index in 0 until serversValue.length()) {
                    val server = serversValue.optJSONObject(index) ?: throw invalid()
                    val typeValue = server.opt("type")
                    if (typeValue !is String || typeValue.isBlank()) throw invalid()
                    if (typeValue.lowercase() !in DNS_TYPES) throw invalid()
                    val tagValue = server.opt("tag")
                    val tag = when {
                        tagValue == null || tagValue == JSONObject.NULL -> index.toString()
                        tagValue is String && tagValue.isNotBlank() -> tagValue
                        else -> throw invalid()
                    }
                    if (dnsTags.put(tag, server) != null) throw invalid()
                    val detour = server.opt("detour")
                    if (detour != null && detour != JSONObject.NULL) {
                        if (detour !is String) throw invalid()
                        if (detour.isNotEmpty() && !nodes.containsKey(detour)) throw invalid()
                    }
                }
            }
            validateNodeDomainResolvers()
            val finalValue = dnsValue.opt("final")
            if (finalValue != null && finalValue != JSONObject.NULL) {
                if (finalValue !is String) throw invalid()
                if (finalValue.isNotEmpty() && !dnsTags.containsKey(finalValue)) throw invalid()
            }
            for (server in dnsTags.values) {
                val resolver = server.opt("domain_resolver")
                if (resolver != null && resolver != JSONObject.NULL) {
                    val reference = dnsReference(resolver)
                    if (reference.isNotEmpty() && !dnsTags.containsKey(reference)) throw invalid()
                }
            }
            validateDnsDependencyCycles()
            val rulesValue = dnsValue.opt("rules")
            if (rulesValue != null && rulesValue != JSONObject.NULL) {
                if (rulesValue !is JSONArray) throw invalid()
                for (index in 0 until rulesValue.length()) {
                    val rule = rulesValue.optJSONObject(index) ?: throw invalid()
                    validateDnsRule(rule, nested = false)
                }
            }
            validateDefaultDomainResolver()
        }

        private fun validateDnsRule(rule: JSONObject, nested: Boolean) {
            val typeValue = rule.opt("type")
            val type = when {
                typeValue == null || typeValue == JSONObject.NULL -> "default"
                typeValue is String -> typeValue.lowercase().ifEmpty { "default" }
                else -> throw invalid()
            }
            when (type) {
                "default" -> Unit
                "logical" -> {
                    val mode = rule.opt("mode")
                    if (mode !is String || mode.lowercase() !in LOGICAL_MODES) throw invalid()
                    val children = rule.opt("rules")
                    if (children !is JSONArray || children.length() == 0) throw invalid()
                    for (index in 0 until children.length()) {
                        val child = children.optJSONObject(index) ?: throw invalid()
                        validateDnsRule(child, nested = true)
                    }
                }
                else -> throw invalid()
            }
            if (nested) {
                if (rule.has("action") || rule.has("server")) throw invalid()
                return
            }
            val actionValue = rule.opt("action")
            val action = when {
                actionValue == null || actionValue == JSONObject.NULL -> "route"
                actionValue is String -> actionValue.lowercase().ifEmpty { "route" }
                else -> throw invalid()
            }
            when (action) {
                "route", "evaluate", "respond", "route-options", "reject", "predefined" -> {
                    if (action == "route" || action == "evaluate") {
                        val server = rule.opt("server")
                        if (server != null && server != JSONObject.NULL) {
                            if (server !is String) throw invalid()
                            if (server.isNotEmpty() && !dnsTags.containsKey(server)) throw invalid()
                        }
                    }
                }
                else -> throw invalid()
            }
        }

        private fun validateNodeDomainResolvers() {
            for (node in nodes.values) {
                val resolver = node.json.opt("domain_resolver")
                if (resolver == null || resolver == JSONObject.NULL) continue
                val reference = dnsReference(resolver)
                if (reference.isNotEmpty() && !dnsTags.containsKey(reference)) throw invalid()
            }
        }

        private fun validateDefaultDomainResolver() {
            val route = root.opt("route") as? JSONObject ?: return
            val resolver = route.opt("default_domain_resolver")
            if (resolver == null || resolver == JSONObject.NULL) return
            val reference = dnsReference(resolver)
            if (reference.isNotEmpty() && !dnsTags.containsKey(reference)) throw invalid()
        }

        private fun validateDnsServerField(rule: JSONObject) {
            val server = rule.opt("server")
            if (server == null || server == JSONObject.NULL) return
            if (server !is String) throw invalid()
            if (server.isNotEmpty() && !dnsTags.containsKey(server)) throw invalid()
        }

        private fun dnsReference(value: Any): String {
            return when (value) {
                is String -> value
                is JSONObject -> {
                    val server = value.opt("server")
                    if (server !is String || server.isEmpty()) throw invalid()
                    server
                }
                else -> throw invalid()
            }
        }

        private fun validateDnsDependencyCycles() {
            val state = HashMap<String, Int>()
            fun visit(tag: String) {
                when (state[tag]) {
                    1 -> throw invalid()
                    2 -> return
                }
                state[tag] = 1
                val server = dnsTags[tag] ?: throw invalid()
                val resolver = server.opt("domain_resolver")
                if (resolver != null && resolver != JSONObject.NULL) {
                    val reference = dnsReference(resolver)
                    if (reference.isNotEmpty()) visit(reference)
                }
                state[tag] = 2
            }
            for (tag in dnsTags.keys) visit(tag)
        }

        private fun validateDependencyCycles() {
            val state = HashMap<String, Int>()
            fun visit(tag: String) {
                when (state[tag]) {
                    1 -> throw invalid()
                    2 -> return
                }
                state[tag] = 1
                val node = nodes[tag] ?: throw invalid()
                for (dependency in dependenciesOf(node)) visit(dependency)
                state[tag] = 2
            }
            for (tag in nodes.keys) visit(tag)
        }

        private fun validateCrossDnsProxyCycles() {
            // DNS detours point to outbounds; outbound domain_resolver fields
            // point back to DNS servers. Walk both namespaces together.
            val state = HashMap<String, Int>()
            fun visit(kind: String, tag: String) {
                val key = "$kind:$tag"
                when (state[key]) {
                    1 -> throw invalid()
                    2 -> return
                }
                state[key] = 1
                if (kind == "out") {
                    val node = nodes[tag] ?: throw invalid()
                    for (dependency in dependenciesOf(node)) visit("out", dependency)
                    val resolver = node.json.opt("domain_resolver")
                    if (resolver != null && resolver != JSONObject.NULL) {
                        val reference = dnsReference(resolver)
                        if (reference.isNotEmpty()) visit("dns", reference)
                    }
                } else {
                    val server = dnsTags[tag] ?: throw invalid()
                    val detour = server.opt("detour")
                    if (detour != null && detour != JSONObject.NULL) {
                        if (detour !is String) throw invalid()
                        if (detour.isNotEmpty()) {
                            if (!nodes.containsKey(detour)) throw invalid()
                            visit("out", detour)
                        }
                    }
                    val resolver = server.opt("domain_resolver")
                    if (resolver != null && resolver != JSONObject.NULL) {
                        val reference = dnsReference(resolver)
                        if (reference.isNotEmpty()) visit("dns", reference)
                    }
                }
                state[key] = 2
            }
            for (tag in nodes.keys) visit("out", tag)
            for (tag in dnsTags.keys) visit("dns", tag)
        }

        private fun dependenciesOf(node: Node): List<String> {
            val dependencies = ArrayList<String>()
            val detour = node.json.opt("detour")
            if (detour != null && detour != JSONObject.NULL) {
                if (detour !is String) throw invalid()
                if (detour.isNotEmpty()) {
                    if (!nodes.containsKey(detour)) throw invalid()
                    dependencies.add(detour)
                }
            }
            if (!node.endpoint && (node.type == "selector" || node.type == "urltest")) {
                val members = node.json.opt("outbounds")
                if (members !is JSONArray) throw invalid()
                for (index in 0 until members.length()) {
                    val tag = members.opt(index)
                    if (tag !is String || tag.isBlank() || !nodes.containsKey(tag)) throw invalid()
                    dependencies.add(tag)
                }
            }
            return dependencies
        }

        private fun validateTunDnsRouting(): Boolean {
            val inbounds = optionalArray(root, "inbounds") ?: return false
            var found = false
            for (index in 0 until inbounds.length()) {
                val inbound = inbounds.optJSONObject(index) ?: throw invalid()
                val typeValue = inbound.opt("type")
                if (typeValue !is String || !typeValue.equals("tun", ignoreCase = true)) continue
                found = true
                validateTunInboundDns(inbound)
            }
            return found
        }

        private fun validateTunInboundDns(inbound: JSONObject) {
            // Android only receives DNS servers and routes when libbox's auto_route is
            // on. Without it, the VPN can be up while system DNS uses the underlying
            // network, so a TUN config that claims DNS protection must set it.
            if (inbound.opt("auto_route") != true) invalidDns()
            val dnsModeValue = inbound.opt("dns_mode")
            if (dnsModeValue != null && dnsModeValue != JSONObject.NULL) {
                if (dnsModeValue !is String) invalidDns()
                val mode = dnsModeValue.lowercase()
                if (mode.isNotEmpty() && mode != "native" && mode != "hijack") invalidDns()
            }
            val prefixes = readTunPrefixes(inbound)
            if (prefixes.isEmpty()) invalidDns()
            val explicitDns = readDnsAddresses(inbound)
            if (explicitDns.isNotEmpty()) {
                // Android routes an address to the TUN only when a route covers it.
                // The interface's own prefix is the one route we can prove here.
                for (address in explicitDns) {
                    if (prefixes.none { it.contains(address) }) invalidDns()
                }
            } else if (prefixes.none { it.hasNextAddress() }) {
                // libbox derives the TUN DNS address from the next address in the
                // first prefix. If no prefix has room, Android gets no VPN DNS.
                invalidDns()
            }
        }

        private fun readTunPrefixes(inbound: JSONObject): List<Cidr> {
            val prefixes = ArrayList<Cidr>()
            prefixes.addAll(readPrefixList(inbound, "address"))
            prefixes.addAll(readPrefixList(inbound, "inet4_address"))
            prefixes.addAll(readPrefixList(inbound, "inet6_address"))
            return prefixes
        }

        private fun readPrefixList(container: JSONObject, name: String): List<Cidr> {
            if (!container.has(name)) return emptyList()
            val value = container.opt(name)
            if (value == null || value == JSONObject.NULL) return emptyList()
            if (value !is JSONArray) invalidDns()
            val prefixes = ArrayList<Cidr>(value.length())
            for (index in 0 until value.length()) {
                val entry = value.opt(index)
                if (entry !is String || entry.isBlank()) invalidDns()
                prefixes.add(parsePrefix(entry))
            }
            return prefixes
        }

        private fun readDnsAddresses(inbound: JSONObject): List<InetAddress> {
            if (!inbound.has("dns_address")) return emptyList()
            val value = inbound.opt("dns_address")
            if (value == null || value == JSONObject.NULL) return emptyList()
            if (value !is JSONArray) invalidDns()
            val addresses = ArrayList<InetAddress>(value.length())
            for (index in 0 until value.length()) {
                val entry = value.opt(index)
                if (entry !is String || entry.isBlank()) invalidDns()
                addresses.add(parseIpLiteral(entry))
            }
            return addresses
        }

        private fun parsePrefix(value: String): Cidr {
            val text = value.trim()
            if (text.isEmpty()) invalidDns()
            val separator = text.lastIndexOf('/')
            val addressText = if (separator >= 0) text.substring(0, separator) else text
            val address = parseIpLiteral(addressText)
            val bits = address.address.size * 8
            val prefix = if (separator >= 0) {
                val parsed = text.substring(separator + 1).toIntOrNull() ?: invalidDns()
                if (parsed !in 0..bits) invalidDns()
                parsed
            } else {
                bits
            }
            return Cidr(address, prefix)
        }

        private fun parseIpLiteral(value: String): InetAddress {
            val text = value.trim()
            if (text.isEmpty() || text.length > 64) invalidDns()
            val looksLikeIpv4 = text.matches(Regex("[0-9]{1,3}(\\.[0-9]{1,3}){3}"))
            if (!looksLikeIpv4 && !text.contains(':')) invalidDns()
            return try {
                InetAddress.getByName(text)
            } catch (_: Exception) {
                invalidDns()
            }
        }

        private fun validateDnsEgress() {
            val dnsValue = root.opt("dns")
            if (dnsValue == null || dnsValue == JSONObject.NULL) invalidDns()
            if (dnsValue !is JSONObject) invalidDns()
            val serversValue = dnsValue.opt("servers")
            if (serversValue == null || serversValue == JSONObject.NULL) invalidDns()
            if (serversValue !is JSONArray || serversValue.length() == 0) invalidDns()
            val firstTag = dnsTags.keys.firstOrNull() ?: invalidDns()
            val finalValue = dnsValue.opt("final")
            val finalTag = when {
                finalValue == null || finalValue == JSONObject.NULL -> firstTag
                finalValue is String -> finalValue.ifEmpty { firstTag }
                else -> invalidDns()
            }
            val queryServing = LinkedHashSet<String>()
            queryServing.add(finalTag)
            val rulesValue = dnsValue.opt("rules")
            if (rulesValue != null && rulesValue != JSONObject.NULL) {
                if (rulesValue !is JSONArray) invalidDns()
                for (index in 0 until rulesValue.length()) {
                    val rule = rulesValue.optJSONObject(index) ?: invalidDns()
                    collectDnsRuleServers(rule, nested = false, into = queryServing)
                }
            }
            val routeValue = root.opt("route")
            if (routeValue is JSONObject) {
                val routeRules = routeValue.opt("rules")
                if (routeRules is JSONArray) {
                    for (index in 0 until routeRules.length()) {
                        val rule = routeRules.optJSONObject(index) ?: invalidDns()
                        collectRouteResolveDnsServers(
                            rule, nested = false, into = queryServing
                        )
                    }
                }
            }
            for (tag in queryServing) {
                val server = dnsTags[tag] ?: invalidDns()
                requireDnsServerEgressAllowed(server)
            }
        }

        private fun collectDnsRuleServers(
            rule: JSONObject,
            nested: Boolean,
            into: MutableSet<String>,
        ) {
            val typeValue = rule.opt("type")
            val type = when {
                typeValue == null || typeValue == JSONObject.NULL -> "default"
                typeValue is String -> typeValue.lowercase().ifEmpty { "default" }
                else -> invalidDns()
            }
            if (type == "logical") {
                val children = rule.opt("rules")
                if (children !is JSONArray || children.length() == 0) invalidDns()
                for (index in 0 until children.length()) {
                    val child = children.optJSONObject(index) ?: invalidDns()
                    collectDnsRuleServers(child, nested = true, into = into)
                }
            } else if (type != "default") {
                invalidDns()
            }
            if (nested) return
            val actionValue = rule.opt("action")
            val action = when {
                actionValue == null || actionValue == JSONObject.NULL -> "route"
                actionValue is String -> actionValue.lowercase().ifEmpty { "route" }
                else -> invalidDns()
            }
            when (action) {
                "route", "evaluate" -> {
                    val server = rule.opt("server")
                    if (server !is String || server.isBlank()) invalidDns()
                    into.add(server)
                }
                "respond", "reject", "predefined", "route-options" -> Unit
                else -> invalidDns()
            }
        }

        private fun collectRouteResolveDnsServers(
            rule: JSONObject,
            nested: Boolean,
            into: MutableSet<String>,
        ) {
            val typeValue = rule.opt("type")
            val type = when {
                typeValue == null || typeValue == JSONObject.NULL -> "default"
                typeValue is String -> typeValue.lowercase().ifEmpty { "default" }
                else -> invalidDns()
            }
            if (type == "logical") {
                val children = rule.opt("rules")
                if (children !is JSONArray || children.length() == 0) invalidDns()
                for (index in 0 until children.length()) {
                    val child = children.optJSONObject(index) ?: invalidDns()
                    collectRouteResolveDnsServers(child, nested = true, into = into)
                }
            } else if (type != "default") {
                invalidDns()
            }
            if (nested) return
            val actionValue = rule.opt("action")
            val action = when {
                actionValue == null || actionValue == JSONObject.NULL -> "route"
                actionValue is String -> actionValue.lowercase().ifEmpty { "route" }
                else -> invalidDns()
            }
            if (action == "resolve") {
                val server = rule.opt("server")
                if (server is String && server.isNotBlank()) into.add(server)
            }
        }

        private fun requireDnsServerEgressAllowed(server: JSONObject) {
            val typeValue = server.opt("type")
            if (typeValue !is String || typeValue.isBlank()) invalidDns()
            when (typeValue.lowercase()) {
                "hosts", "fakeip" -> return
                "local", "dhcp", "mdns", "resolved" -> invalidDns()
                "tailscale" -> requireEndpointDns(server, "tailscale")
                "openconnect" -> requireEndpointDns(server, "openconnect")
                "openvpn" -> requireEndpointDns(server, "openvpn-client")
                "udp", "tcp", "tls", "https", "quic", "h3" -> requireSecureDetour(server)
                else -> invalidDns()
            }
        }

        private fun requireEndpointDns(server: JSONObject, expectedEndpointType: String) {
            val endpointValue = server.opt("endpoint")
            if (endpointValue !is String || endpointValue.isBlank()) invalidDns()
            val endpoint = nodes[endpointValue] ?: invalidDns()
            if (!endpoint.endpoint || endpoint.type != expectedEndpointType) invalidDns()
            when (safetyOf(endpoint)) {
                Egress.SECURE, Egress.BLOCK -> Unit
                else -> invalidDns()
            }
        }

        private fun requireSecureDetour(server: JSONObject) {
            val address = server.opt("server")
            if (address !is String || address.isBlank()) invalidDns()
            val detourValue = server.opt("detour")
            if (detourValue !is String || detourValue.isBlank()) invalidDns()
            val detour = nodes[detourValue] ?: invalidDns()
            when (safetyOf(detour)) {
                Egress.SECURE, Egress.BLOCK -> Unit
                else -> invalidDns()
            }
        }

        private data class Cidr(val address: InetAddress, val prefix: Int) {
            private val bits = address.address.size * 8

            fun contains(other: InetAddress): Boolean {
                val left = address.address
                val right = other.address
                if (left.size != right.size || prefix !in 0..bits) return false
                var remaining = prefix
                for (index in left.indices) {
                    if (remaining <= 0) break
                    val shift = 8 - minOf(remaining, 8)
                    val mask = (0xFF shl shift) and 0xFF
                    if ((left[index].toInt() and mask) != (right[index].toInt() and mask)) {
                        return false
                    }
                    remaining -= 8
                }
                return true
            }

            fun hasNextAddress(): Boolean {
                val next = nextAddress() ?: return false
                return contains(next)
            }

            private fun nextAddress(): InetAddress? {
                val bytes = address.address.copyOf()
                for (index in bytes.indices.reversed()) {
                    val value = bytes[index].toInt() and 0xFF
                    if (value != 0xFF) {
                        bytes[index] = (value + 1).toByte()
                        return InetAddress.getByAddress(bytes)
                    }
                    bytes[index] = 0
                }
                return null
            }
        }

        private fun invalidDns(): Nothing = throw IllegalArgumentException(
            "پیکربندی DNS امن و قابل اعتماد ندارد و پذیرفته نمی‌شود."
        )

        private fun invalid() = IllegalArgumentException(
            "پیکربندی sing-box مسیر خروج امن و قابل اعتماد ندارد و پذیرفته نمی‌شود."
        )

        private companion object {
            val TLS_REQUIRED_OUTBOUNDS = setOf("hysteria", "hysteria2", "tuic", "anytls", "naive")
            val ENCRYPTED_OUTBOUNDS = setOf("snell", "ssh", "tor")
            val PLAINTEXT_VMESS_SECURITY = setOf("none", "zero")
            val VMESS_SECURITY = setOf(
                "auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305"
            )
            // sing-box 1.14.4 shadowaead + shadowaead_2022 lists. Legacy stream
            // ciphers (rc4-md5, CFB/CTR, chacha20-ietf) are unauthenticated.
            val SHADOWSOCKS_METHODS = setOf(
                "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
                "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
                "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
                "2022-blake3-chacha20-poly1305",
            )
            val TLS_SAFE_VERSIONS = setOf("1.2", "1.3")
            val OPENVPN_AEAD_CIPHERS = setOf(
                "AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "CHACHA20-POLY1305"
            )
            val OPENVPN_STATIC_KEY_CIPHERS = setOf(
                "AES-128-CBC", "AES-192-CBC", "AES-256-CBC",
                "ARIA-128-CBC", "ARIA-192-CBC", "ARIA-256-CBC",
                "CAMELLIA-128-CBC", "CAMELLIA-192-CBC", "CAMELLIA-256-CBC",
                "SEED-CBC", "SM4-CBC",
            )
            val OPENVPN_AUTH_DIGESTS = setOf(
                "SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "RIPEMD160"
            )
            val LOGICAL_MODES = setOf("and", "or")
            val DNS_TYPES = setOf(
                "udp", "tcp", "tls", "https", "quic", "h3", "local", "hosts",
                "fakeip", "dhcp", "mdns", "tailscale", "openconnect", "openvpn",
                "resolved",
            )
        }
    }
}
