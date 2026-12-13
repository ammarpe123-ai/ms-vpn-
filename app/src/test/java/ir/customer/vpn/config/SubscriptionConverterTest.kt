package ir.customer.vpn.config

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SubscriptionConverterTest {
    private val uuid = "11111111-1111-4111-8111-111111111111"
    private val realityKey = "A".repeat(43)

    @Test
    fun convertsVlessTlsWebSocketIntoCompleteTunConfig() {
        val config = SubscriptionConverter.buildConfig(
            "vless://$uuid@example.com:443" +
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
        val dnsServer = config.getJSONObject("dns").getJSONArray("servers").getJSONObject(0)
        assertEquals("https", dnsServer.getString("type"))
        assertEquals("1.1.1.1", dnsServer.getString("server"))
        assertEquals("/dns-query", dnsServer.getString("path"))
        assertEquals("proxy", dnsServer.getString("detour"))
        assertFalse(dnsServer.has("address"))
        assertEquals("proxy", config.getJSONObject("route").getString("final"))
    }

    @Test
    fun convertsRealityAndGrpc() {
        val config = SubscriptionConverter.buildConfig(
            "vless://$uuid@edge.example:443" +
                "?security=reality&sni=www.example.com&fp=chrome&pbk=$realityKey&sid=abcd" +
                "&type=grpc&serviceName=tunnel"
        )
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        val reality = outbound.getJSONObject("tls").getJSONObject("reality")
        assertEquals(realityKey, reality.getString("public_key"))
        assertEquals("abcd", reality.getString("short_id"))
        assertEquals("tunnel", outbound.getJSONObject("transport").getString("service_name"))
    }

    @Test
    fun acceptsVlessLinkWithSpacedDisplayNameFragment() {
        // java.net.URI rejects a raw space in the fragment; the fragment is only a
        // label, so it must not make an otherwise valid link unconvertible.
        val config = SubscriptionConverter.buildConfig(
            "vless://$uuid@example.com:443?security=tls&sni=example.com#Germany 01"
        )
        assertEquals(
            "example.com",
            config.getJSONArray("outbounds").getJSONObject(0).getString("server")
        )
    }

    @Test
    fun convertsParsedVlessLinkWithPersianSpacedFragment() {
        val parsed = SubscriptionParser.parse(
            "vless://$uuid@example.com:443?security=tls&sni=example.com#سرور آلمان"
        )
        assertTrue(parsed is SubscriptionContent.ShareLinks)
        val config = JSONObject(
            SubscriptionConverter.toSingBoxConfig(
                (parsed as SubscriptionContent.ShareLinks).servers
            )
        )
        assertEquals(
            "example.com",
            config.getJSONArray("outbounds").getJSONObject(0).getString("server")
        )
    }

    @Test
    fun normalizesIpv6ServerHostWithoutBrackets() {
        val config = SubscriptionConverter.buildConfig(
            "vless://$uuid@[2001:db8::1]:443?security=tls"
        )
        assertEquals(
            "2001:db8::1",
            config.getJSONArray("outbounds").getJSONObject(0).getString("server")
        )
    }

    @Test
    fun rejectsInvalidUuidInsteadOfForwardingItToTheCore() {
        listOf(
            "vless://not-a-uuid@example.com:443?security=tls",
            "vless://11111111-1111-4111-8111@example.com:443?security=tls",
            "vless://@example.com:443?security=tls"
        ).forEach { link ->
            val result = runCatching { SubscriptionConverter.buildConfig(link) }
            assertTrue("link=$link", result.isFailure)
        }
    }

    @Test
    fun rejectsCredentialInUuidPosition() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://$uuid:secret@example.com:443?security=tls"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsFlowWithoutTlsOrReality() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://$uuid@example.com:443?security=none&flow=xtls-rprx-vision"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsTcpHttpHeaderObfuscationInsteadOfDroppingIt() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://$uuid@example.com:443?security=tls&type=tcp&headerType=http"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun acceptsTcpWithExplicitNoneHeaderType() {
        val config = SubscriptionConverter.buildConfig(
            "vless://$uuid@example.com:443?security=tls&type=tcp&headerType=none"
        )
        assertEquals(
            "example.com",
            config.getJSONArray("outbounds").getJSONObject(0).getString("server")
        )
    }

    @Test
    fun mapsWebSocketEarlyDataOptions() {
        val config = SubscriptionConverter.buildConfig(
            "vless://$uuid@example.com:443?security=tls&type=ws&path=%2F" +
                "&ed=2048&eh=Sec-WebSocket-Protocol"
        )
        val transport = config.getJSONArray("outbounds").getJSONObject(0)
            .getJSONObject("transport")
        assertEquals(2048, transport.getInt("max_early_data"))
        assertEquals(
            "Sec-WebSocket-Protocol",
            transport.getString("early_data_header_name")
        )
    }

    @Test
    fun rejectsInvalidWebSocketEarlyData() {
        listOf("abc", "-1", "70000").forEach { value ->
            val result = runCatching {
                SubscriptionConverter.buildConfig(
                    "vless://$uuid@example.com:443?security=tls&type=ws&ed=$value"
                )
            }
            assertTrue("ed=$value", result.isFailure)
        }
    }

    @Test
    fun rejectsControlCharactersInWebSocketHostHeader() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://$uuid@example.com:443?security=tls&type=ws" +
                    "&host=example.com%0d%0aX-Injected%3A%20yes"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsGrpcMultiMode() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://$uuid@example.com:443?security=tls&type=grpc" +
                    "&serviceName=tunnel&mode=multi"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsRealityWithoutSni() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://$uuid@example.com:443?security=reality&fp=chrome&pbk=$realityKey"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun keepsAlpnList() {
        val config = SubscriptionConverter.buildConfig(
            "vless://$uuid@example.com:443?security=tls&alpn=h2,http/1.1"
        )
        val alpn = config.getJSONArray("outbounds").getJSONObject(0)
            .getJSONObject("tls").getJSONArray("alpn")
        assertEquals(listOf("h2", "http/1.1"), (0 until alpn.length()).map { alpn.getString(it) })
    }

    @Test
    fun rejectsMalformedQueryPercentEncoding() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://$uuid@example.com:443?security=tls&path=%zz"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsMissingServerPort() {
        val result = runCatching {
            SubscriptionConverter.buildConfig("vless://$uuid@example.com?security=tls")
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun selectsFirstSupportedVlessWhenSubscriptionStartsWithOtherProtocols() {
        val servers = listOf(
            ServerLink(ProtocolFamily.VMESS, "vmess://not-converted"),
            ServerLink(ProtocolFamily.VLESS,
                "vless://$uuid@edge.example:443?security=tls&sni=edge.example")
        )
        val config = JSONObject(SubscriptionConverter.toSingBoxConfig(servers))
        assertEquals("edge.example", config.getJSONArray("outbounds").getJSONObject(0).getString("server"))
    }

    @Test
    fun rejectsSubscriptionWithoutSupportedVless() {
        val result = runCatching {
            SubscriptionConverter.toSingBoxConfig(
                listOf(
                    ServerLink(ProtocolFamily.VMESS, "vmess://not-converted"),
                    ServerLink(ProtocolFamily.TROJAN, "trojan://secret@example.org:443")
                )
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun unsupportedProtocolErrorNamesTheProtocolsWithoutLeakingLinks() {
        val error = runCatching {
            SubscriptionConverter.toSingBoxConfig(
                listOf(ServerLink(ProtocolFamily.VMESS, "vmess://secret@example.org"))
            )
        }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
        val message = error?.message.orEmpty()
        assertTrue(message.contains("VLESS"))
        assertTrue(message.contains("vmess"))
        assertFalse(message.contains("secret@example.org"))
    }

    @Test
    fun rejectsUnsupportedTransportInsteadOfSilentlyDroppingIt() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://$uuid@example.com:443?type=xhttp"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsRealityWithoutPublicKey() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://$uuid@example.com:443?security=reality&sni=example.com&fp=chrome"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun parserAcceptsSingBoxJsonWithTypedOutbound() {
        val result = SubscriptionParser.parse(
            """{"outbounds":[{"type":"direct","tag":"direct"}]}"""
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
        val payload = "vless://$uuid@example.com:443"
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
            "vless://$uuid@example.com:443?security=tls&type=ws&path=%2Fedge+v2"
        )
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("/edge+v2", outbound.getJSONObject("transport").getString("path"))
    }

    @Test
    fun routesApplicationDnsThroughProxyAndKeepsBootstrapLocal() {
        val config = SubscriptionConverter.buildConfig(
            "vless://$uuid@example.com:443?security=tls&sni=example.com"
        )
        val dns = config.getJSONObject("dns")
        val servers = dns.getJSONArray("servers")
        val objects = (0 until servers.length()).map { servers.getJSONObject(it) }
        val remote = objects.first { it.getString("tag") == "dns-remote" }
        val bootstrap = objects.first { it.getString("tag") == "dns-bootstrap" }

        assertEquals("https", remote.getString("type"))
        assertEquals("proxy", remote.getString("detour"))
        assertEquals("local", bootstrap.getString("type"))
        assertFalse(bootstrap.has("detour"))
        assertEquals("dns-remote", dns.getString("final"))

        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("dns-bootstrap", outbound.getString("domain_resolver"))
        assertEquals(
            "dns-bootstrap",
            config.getJSONObject("route").getString("default_domain_resolver")
        )
        // Ordinary DNS must never be generated with a direct detour. The
        // bootstrap resolver has no detour and is used only for the proxy host.
        assertFalse(
            objects.any {
                it.getString("tag") != "dns-bootstrap" && it.optString("detour") == "direct"
            }
        )
    }

    @Test
    fun rejectsDuplicateCriticalQueryParameters() {
        listOf(
            "security=tls&security=none",
            "type=ws&type=tcp",
            "sni=a.example&sni=b.example"
        ).forEach { query ->
            val result = runCatching {
                SubscriptionConverter.buildConfig("vless://$uuid@example.com:443?$query")
            }
            assertTrue("query=$query", result.isFailure)
        }
    }

    @Test
    fun rejectsUnknownQueryParameterInsteadOfDroppingIt() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://$uuid@example.com:443?security=tls&unknownParam=value"
            )
        }
        assertTrue(result.isFailure)
        assertTrue(result.exceptionOrNull()?.message.orEmpty().contains("unknownParam"))
    }

    @Test
    fun rejectsRealitySpiderXInsteadOfDroppingIt() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://$uuid@example.com:443?security=reality&sni=example.com&fp=chrome" +
                    "&pbk=$realityKey&spx=%2F"
            )
        }
        assertTrue(result.isFailure)
        assertTrue(result.exceptionOrNull()?.message.orEmpty().contains("spx"))
    }

    @Test
    fun mapsSupportedPacketEncoding() {
        val config = SubscriptionConverter.buildConfig(
            "vless://$uuid@example.com:443?security=tls&packetEncoding=xudp"
        )
        assertEquals(
            "xudp",
            config.getJSONArray("outbounds").getJSONObject(0).getString("packet_encoding")
        )
    }

    @Test
    fun rejectsUnsupportedPacketEncoding() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://$uuid@example.com:443?security=tls&packetEncoding=bogus"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsWebSocketOnlyParameterOnTcp() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://$uuid@example.com:443?security=tls&type=tcp&host=example.com"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsGrpcOnlyParameterOnTcp() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://$uuid@example.com:443?security=tls&type=tcp&serviceName=tunnel"
            )
        }
        assertTrue(result.isFailure)
    }

    @Test
    fun rejectsWebSocketPathWithoutLeadingSlash() {
        val result = runCatching {
            SubscriptionConverter.buildConfig(
                "vless://$uuid@example.com:443?security=tls&type=ws&path=edge"
            )
        }
        assertTrue(result.isFailure)
    }
}
