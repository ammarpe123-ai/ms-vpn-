package ir.customer.vpn.config

import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SubscriptionConverterTest {
    private val VALID_REALITY_KEY = "A".repeat(43)

    @Test
    fun convertsVlessTlsWebSocketIntoCompleteTunConfig() {
        val config = SubscriptionConverter.buildConfig(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443" +
                "?encryption=none&security=tls&sni=cdn.example.com&type=ws" +
                "&host=cdn.example.com&path=%2Fedge%3Fv%3D1#test"
        )
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("vless", outbound.getString("type"))
        assertEquals("example.com", outbound.getString("server"))
        assertEquals("cdn.example.com", outbound.getJSONObject("tls").getString("server_name"))
        assertEquals("/edge?v=1", outbound.getJSONObject("transport").getString("path"))
        assertTrue(config.getJSONArray("inbounds").getJSONObject(0).getBoolean("auto_route"))
        assertEquals(1500, config.getJSONArray("inbounds").getJSONObject(0).getInt("mtu"))
        val dnsServers = config.getJSONObject("dns").getJSONArray("servers")
        val bootstrap = dnsServers.getJSONObject(0)
        assertEquals("https", bootstrap.getString("type"))
        assertEquals("dns-bootstrap", bootstrap.getString("tag"))
        assertEquals("1.1.1.1", bootstrap.getString("server"))
        assertEquals(443, bootstrap.getInt("server_port"))
        assertEquals("/dns-query", bootstrap.getString("path"))
        assertEquals(
            "cloudflare-dns.com",
            bootstrap.getJSONObject("tls").getString("server_name")
        )
        assertFalse("bootstrap DoH must dial directly to avoid a proxy DNS loop", bootstrap.has("detour"))
        assertEquals("dns-remote", config.getJSONObject("dns").getString("final"))
        val dnsServer = dnsServers.getJSONObject(1)
        assertEquals("https", dnsServer.getString("type"))
        assertEquals("dns-remote", dnsServer.getString("tag"))
        assertEquals("1.1.1.1", dnsServer.getString("server"))
        assertEquals("/dns-query", dnsServer.getString("path"))
        assertEquals(
            "cloudflare-dns.com",
            dnsServer.getJSONObject("tls").getString("server_name")
        )
        assertEquals("proxy", dnsServer.getString("detour"))
        assertFalse(dnsServer.has("address"))
        val proxy = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("dns-bootstrap", proxy.getJSONObject("domain_resolver").getString("server"))
        val route = config.getJSONObject("route")
        assertEquals("proxy", route.getString("final"))
        assertEquals("dns-bootstrap", route.getString("default_domain_resolver"))
        val dnsRule = route.getJSONArray("rules").getJSONObject(0)
        assertEquals("dns", dnsRule.getString("protocol"))
        assertEquals("hijack-dns", dnsRule.getString("action"))
    }

    @Test
    fun globalDomainResolverUsesDirectBootstrapWithoutProxyLoop() {
        val config = SubscriptionConverter.buildConfig(
            "vless://11111111-1111-4111-8111-111111111111@edge.example:443" +
                "?security=tls&sni=edge.example&type=ws&path=%2Fvpn"
        )
        // sing-box 1.14 requires every dial field to resolve through the global
        // resolver. Routing that resolver through the proxy would recurse.
        assertEquals(
            "dns-bootstrap",
            config.getJSONObject("route").getString("default_domain_resolver")
        )
        val servers = config.getJSONObject("dns").getJSONArray("servers")
        assertFalse("bootstrap DNS must dial directly", servers.getJSONObject(0).has("detour"))
        assertEquals("proxy", servers.getJSONObject(1).getString("detour"))
    }

    @Test
    fun rejectsTlsWhenCertificateVerificationIsDisabled() {
        for (value in listOf("true", "1", "yes")) {
            val result = runCatching {
                SubscriptionConverter.buildConfig(
                    "vless://11111111-1111-4111-8111-111111111111@edge.example:443" +
                        "?security=tls&sni=edge.example&allowInsecure=$value"
                )
            }
            assertTrue("allowInsecure=$value must be rejected", result.isFailure)
        }
    }

    @Test
    fun keepsTlsCertificateVerificationEnabledWhenExplicitlyFalse() {
        for (value in listOf("false", "False", "0")) {
            val config = SubscriptionConverter.buildConfig(
                "vless://11111111-1111-4111-8111-111111111111@edge.example:443" +
                    "?security=tls&sni=edge.example&allowInsecure=$value"
            )
            val tls = config.getJSONArray("outbounds").getJSONObject(0).getJSONObject("tls")
            assertFalse("allowInsecure=$value must keep verification enabled", tls.getBoolean("insecure"))
        }
    }

    @Test
    fun stripsIpv6BracketsFromEndpointAddress() {
        val config = SubscriptionConverter.buildConfig(
            "vless://11111111-1111-4111-8111-111111111111@[2001:db8::1]:443" +
                "?security=tls&sni=edge.example"
        )
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("2001:db8::1", outbound.getString("server"))
    }

    @Test
    fun convertsRealityAndGrpc() {
        val config = SubscriptionConverter.buildConfig(
            "vless://11111111-1111-4111-8111-111111111111@edge.example:443" +
                "?security=reality&sni=www.example.com&fp=chrome&pbk=${VALID_REALITY_KEY}&sid=abcd" +
                "&type=grpc&serviceName=tunnel"
        )
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        val reality = outbound.getJSONObject("tls").getJSONObject("reality")
        assertEquals(VALID_REALITY_KEY, reality.getString("public_key"))
        assertEquals("abcd", reality.getString("short_id"))
        assertEquals("tunnel", outbound.getJSONObject("transport").getString("service_name"))
    }

    @Test
    fun rejectsRealityWithoutSni() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://11111111-1111-4111-8111-111111111111@edge.example:443" +
                    "?security=reality&fp=chrome&pbk=$VALID_REALITY_KEY"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsRealityWithMalformedPublicKey() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://11111111-1111-4111-8111-111111111111@edge.example:443" +
                    "?security=reality&sni=www.example.com&fp=chrome&pbk=publicKey"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsVisionFlowWithoutTls() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://11111111-1111-4111-8111-111111111111@edge.example:443?flow=xtls-rprx-vision"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsVlessWithoutSecurityParameter() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://11111111-1111-4111-8111-111111111111@edge.example:443?type=ws&path=%2Fvpn"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsVlessWithExplicitNoneSecurity() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://11111111-1111-4111-8111-111111111111@edge.example:443?security=none&type=ws"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsVlessWithEmptySecurityParameter() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://11111111-1111-4111-8111-111111111111@edge.example:443?security=&type=ws"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun skipsPlaintextVlessEntryAndUsesEncryptedOne() {
        val servers = listOf(
            ServerLink(ProtocolFamily.VLESS,
                "vless://11111111-1111-4111-8111-111111111111@edge.example:443?security=none"),
            ServerLink(ProtocolFamily.VLESS,
                "vless://11111111-1111-4111-8111-111111111111@edge.example:8443?security=tls&sni=edge.example")
        )
        val config = org.json.JSONObject(SubscriptionConverter.toSingBoxConfig(servers))
        assertEquals(8443, config.getJSONArray("outbounds").getJSONObject(0).getInt("server_port"))
    }

    @Test
    fun rejectsLegacyHttpObfuscationInsteadOfDroppingIt() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://11111111-1111-4111-8111-111111111111@edge.example:443?type=tcp&headerType=http"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun skipsInvalidVlessEntryAndUsesNextConvertibleOne() {
        val servers = listOf(
            ServerLink(ProtocolFamily.VLESS, "vless://11111111-1111-4111-8111-111111111111@edge.example:443?type=xhttp"),
            ServerLink(ProtocolFamily.VLESS,
                "vless://11111111-1111-4111-8111-111111111111@edge.example:8443?security=tls&sni=edge.example")
        )
        val config = org.json.JSONObject(SubscriptionConverter.toSingBoxConfig(servers))
        assertEquals(8443, config.getJSONArray("outbounds").getJSONObject(0).getInt("server_port"))
    }

    @Test
    fun selectsFirstSupportedVlessWhenSubscriptionStartsWithOtherProtocols() {
        val servers = listOf(
            ServerLink(ProtocolFamily.VMESS, "vmess://not-converted"),
            ServerLink(ProtocolFamily.VLESS,
                "vless://11111111-1111-4111-8111-111111111111@edge.example:443?security=tls&sni=edge.example")
        )
        val config = org.json.JSONObject(SubscriptionConverter.toSingBoxConfig(servers))
        assertEquals("edge.example", config.getJSONArray("outbounds").getJSONObject(0).getString("server"))
    }

    @Test
    fun rejectsSubscriptionWithoutSupportedVless() {
        val result = runCatching {
            SubscriptionConverter.toSingBoxConfig(
                listOf(ServerLink(ProtocolFamily.VMESS, "vmess://not-converted"))
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsUnsupportedTransportInsteadOfSilentlyDroppingIt() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=xhttp"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsDuplicateSecurityParametersInsteadOfSilentlyChoosingOne() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://11111111-1111-4111-8111-111111111111@example.com:443" +
                    "?security=tls&security=none"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsUnknownParametersInsteadOfSilentlyDroppingOptions() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://11111111-1111-4111-8111-111111111111@example.com:443" +
                    "?security=tls&packetEncoding=xudp"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsMalformedUuidBeforeBuildingOutbound() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://not-a-uuid@example.com:443?security=tls"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsRealityWithoutPublicKey() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=reality&fp=chrome"
            )
        }
        assertTrue(result.isFailure)
    }
    @Test
    fun parserAcceptsSingBoxJsonWithTypedOutbound() {
        val result = SubscriptionParser.parse(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}]}"""
        )
        assertTrue(result is SubscriptionContent.SingBoxJson)
    }

    @Test
    fun parserRejectsMissingEmptyAndMalformedOutbounds() {
        val invalid = listOf(
            """{"inbounds":[]}""",
            """{"outbounds":[]}""",
            """{"outbounds":[{"tag":"proxy"}]}""",
            """{"outbounds":["direct"]}"""
        )
        invalid.forEach { json ->
            val result = runCatching { SubscriptionParser.parse(json) }
            assertTrue(result.exceptionOrNull() is SubscriptionParseException)
        }
    }

    @Test
    fun parserRecognizesBase64EncodedVlessSubscription() {
        val payload = "vless://11111111-1111-4111-8111-111111111111@example.com:443"
        val encoded = java.util.Base64.getEncoder().encodeToString(payload.toByteArray())
        val result = SubscriptionParser.parse(encoded)
        assertTrue(result is SubscriptionContent.ShareLinks)
        assertEquals(ProtocolFamily.VLESS, (result as SubscriptionContent.ShareLinks).servers.single().protocol)
    }

    @Test
    fun parserRejectsOversizedInputBeforeParsing() {
        val result = runCatching {
            SubscriptionParser.parse("x".repeat(2 * 1024 * 1024 + 1))
        }
        assertTrue(result.exceptionOrNull() is SubscriptionParseException)
    }


    @Test
    fun preservesLiteralPlusInWebSocketPath() {
        val config = SubscriptionConverter.buildConfig(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&type=ws&path=%2Fedge+v2"
        )
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("/edge+v2", outbound.getJSONObject("transport").getString("path"))
    }

    private fun vmessLink(fields: Map<String, Any?>): String {
        val json = org.json.JSONObject()
        fields.forEach { (key, value) -> json.put(key, value) }
        return "vmess://" + java.util.Base64.getEncoder()
            .encodeToString(json.toString().toByteArray(Charsets.UTF_8))
    }

    private fun ssUserInfo(method: String, password: String): String =
        java.util.Base64.getUrlEncoder().withoutPadding()
            .encodeToString("$method:$password".toByteArray(Charsets.UTF_8))

    @Test
    fun convertsTrojanTlsWebSocket() {
        val config = SubscriptionConverter.buildTrojanConfig(
            "trojan://secret-pass@edge.example:443?security=tls&sni=cdn.example.com" +
                "&type=ws&host=cdn.example.com&path=%2Fvpn#node"
        )
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("trojan", outbound.getString("type"))
        assertEquals("secret-pass", outbound.getString("password"))
        assertEquals("edge.example", outbound.getString("server"))
        assertEquals(443, outbound.getInt("server_port"))
        assertTrue(outbound.getJSONObject("tls").getBoolean("enabled"))
        assertEquals("cdn.example.com", outbound.getJSONObject("tls").getString("server_name"))
        assertEquals("/vpn", outbound.getJSONObject("transport").getString("path"))
        SingBoxConfigSecurityValidator.requireSecureDns(config.toString())
    }

    @Test
    fun trojanDefaultsToTlsWhenSecurityIsOmitted() {
        val config = SubscriptionConverter.buildTrojanConfig(
            "trojan://secret-pass@edge.example:443"
        )
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        assertTrue(outbound.getJSONObject("tls").getBoolean("enabled"))
        assertEquals("edge.example", outbound.getJSONObject("tls").getString("server_name"))
    }

    @Test
    fun rejectsTrojanWithoutTlsOrPassword() {
        listOf(
            "trojan://@edge.example:443",
            "trojan://secret@edge.example:443?security=none",
            "trojan://secret@edge.example:443?allowInsecure=true",
            "trojan://secret@edge.example:443?headerType=http",
            "trojan://secret@edge.example:443?unknown=value"
        ).forEach { link ->
            assertTrue(link, runCatching { SubscriptionConverter.buildTrojanConfig(link) }.isFailure)
        }
    }

    @Test
    fun convertsVmessWebSocketWithTls() {
        val link = vmessLink(mapOf(
            "v" to "2",
            "ps" to "test",
            "add" to "edge.example",
            "port" to "443",
            "id" to "11111111-1111-4111-8111-111111111111",
            "aid" to "0",
            "scy" to "auto",
            "net" to "ws",
            "type" to "none",
            "host" to "cdn.example.com",
            "path" to "/vpn",
            "tls" to "tls",
            "sni" to "cdn.example.com",
            "alpn" to "h2,http/1.1",
            "fp" to "chrome"
        ))
        val config = SubscriptionConverter.buildVmessConfig(link)
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("vmess", outbound.getString("type"))
        assertEquals("auto", outbound.getString("security"))
        assertEquals(0, outbound.getInt("alter_id"))
        assertEquals("ws", outbound.getJSONObject("transport").getString("type"))
        assertEquals("cdn.example.com", outbound.getJSONObject("transport")
            .getJSONObject("headers").getString("Host"))
        assertEquals("/vpn", outbound.getJSONObject("transport").getString("path"))
        assertEquals("cdn.example.com", outbound.getJSONObject("tls").getString("server_name"))
        assertEquals("chrome", outbound.getJSONObject("tls").getJSONObject("utls").getString("fingerprint"))
        SingBoxConfigSecurityValidator.requireSecureDns(config.toString())
    }

    @Test
    fun convertsVmessTcpWithoutTlsWhenAeadSecurityIsUsed() {
        val link = vmessLink(mapOf(
            "add" to "edge.example",
            "port" to 8443,
            "id" to "11111111-1111-4111-8111-111111111111",
            "scy" to "aes-128-gcm",
            "net" to "tcp"
        ))
        val outbound = SubscriptionConverter.buildVmessConfig(link)
            .getJSONArray("outbounds").getJSONObject(0)
        assertFalse(outbound.has("tls"))
        assertEquals("aes-128-gcm", outbound.getString("security"))
    }

    @Test
    fun rejectsUnsafeVmessVariants() {
        val base = mutableMapOf<String, Any?>(
            "add" to "edge.example",
            "port" to "443",
            "id" to "11111111-1111-4111-8111-111111111111",
            "net" to "tcp"
        )
        val variants = listOf(
            base + ("scy" to "none"),
            base + ("scy" to "zero"),
            base + ("scy" to "aes-128-cfb"),
            base + ("net" to "h2"),
            base + ("type" to "http"),
            base + ("allowInsecure" to true),
            base + ("skip-cert-verify" to true),
            base + ("unknown-field" to "x")
        )
        variants.forEach { fields ->
            assertTrue(fields.toString(), runCatching {
                SubscriptionConverter.buildVmessConfig(vmessLink(fields))
            }.isFailure)
        }
        assertTrue(runCatching {
            SubscriptionConverter.buildVmessConfig(vmessLink(base + ("id" to "not-a-uuid")))
        }.isFailure)
        assertTrue(runCatching {
            SubscriptionConverter.buildVmessConfig("vmess://not-base64")
        }.isFailure)
    }

    @Test
    fun rejectsDuplicateKeysInVmessJson() {
        val json = """{"add":"edge.example","port":"443","id":"11111111-1111-4111-8111-111111111111","add":"other.example"}"""
        val link = "vmess://" + java.util.Base64.getEncoder()
            .encodeToString(json.toByteArray(Charsets.UTF_8))
        assertTrue(runCatching { SubscriptionConverter.buildVmessConfig(link) }.isFailure)
    }

    @Test
    fun convertsSip002ShadowsocksLink() {
        val link = "ss://${ssUserInfo("aes-256-gcm", "secret-pass")}@edge.example:8388#node"
        val outbound = SubscriptionConverter.buildShadowsocksConfig(link)
            .getJSONArray("outbounds").getJSONObject(0)
        assertEquals("shadowsocks", outbound.getString("type"))
        assertEquals("aes-256-gcm", outbound.getString("method"))
        assertEquals("secret-pass", outbound.getString("password"))
        assertEquals("edge.example", outbound.getString("server"))
        assertEquals(8388, outbound.getInt("server_port"))
    }

    @Test
    fun convertsLegacyShadowsocksLink() {
        val payload = java.util.Base64.getEncoder()
            .encodeToString("chacha20-ietf-poly1305:legacy-pass@edge.example:8388".toByteArray())
        val outbound = SubscriptionConverter.buildShadowsocksConfig("ss://$payload#legacy")
            .getJSONArray("outbounds").getJSONObject(0)
        assertEquals("chacha20-ietf-poly1305", outbound.getString("method"))
        assertEquals("legacy-pass", outbound.getString("password"))
        assertEquals(8388, outbound.getInt("server_port"))
    }

    @Test
    fun rejectsUnsafeShadowsocksVariants() {
        listOf(
            "ss://${ssUserInfo("none", "pass")}@edge.example:8388",
            "ss://${ssUserInfo("rc4-md5", "pass")}@edge.example:8388",
            "ss://${ssUserInfo("aes-256-gcm", "pass")}@edge.example:8388?plugin=obfs-local",
            "ss://${ssUserInfo("aes-256-gcm", "pass")}@edge.example:8388?unknown=value"
        ).forEach { link ->
            assertTrue(link, runCatching { SubscriptionConverter.buildShadowsocksConfig(link) }.isFailure)
        }
    }

    @Test
    fun mixedSubscriptionUsesFirstConvertibleSupportedProtocol() {
        val servers = listOf(
            ServerLink(ProtocolFamily.VMESS, "vmess://not-base64"),
            ServerLink(
                ProtocolFamily.TROJAN,
                "trojan://secret@edge.example:443?security=tls&sni=edge.example"
            ),
            ServerLink(
                ProtocolFamily.SHADOWSOCKS,
                "ss://${ssUserInfo("aes-256-gcm", "pass")}@other.example:8388"
            )
        )
        val config = org.json.JSONObject(SubscriptionConverter.toSingBoxConfig(servers))
        assertEquals("trojan", config.getJSONArray("outbounds").getJSONObject(0).getString("type"))
        SingBoxConfigSecurityValidator.requireSecureDns(config.toString())
    }

}
