package ir.customer.vpn.config

import org.junit.Assert.assertTrue
import org.junit.Test

class SingBoxSecureDnsValidatorTest {
    @Test
    fun acceptsConverterGeneratedConfig() {
        val config = SubscriptionConverter.toSingBoxConfig(
            listOf(
                ServerLink(
                    ProtocolFamily.VLESS,
                    "vless://11111111-1111-4111-8111-111111111111@edge.example:443" +
                        "?security=tls&sni=edge.example&type=ws&path=%2Fvpn"
                )
            )
        )
        accept(config)
    }

    @Test
    fun acceptsTunneledNetworkDnsServers() {
        for (type in listOf("udp", "tcp", "tls", "https", "quic", "h3")) {
            accept(
                config(
                    dns(
                        dnsServer(type, "remote", """"server":"1.1.1.1","detour":"proxy""""),
                        final = "remote",
                    )
                )
            )
        }
    }

    @Test
    fun acceptsHostsAndFakeIpAsNonEgress() {
        accept(
            config(
                dns(
                    """{"type":"hosts","tag":"local-hosts","predefined":{"example.com":"127.0.0.1"}}""",
                    final = "local-hosts",
                )
            )
        )
        accept(config(dns("""{"type":"fakeip","tag":"fake"}""", final = "fake")))
    }

    @Test
    fun acceptsBootstrapOnlyDirectServerWhenFinalIsTunneled() {
        val outbounds = """
            [
              {"type":"vless","tag":"proxy","tls":{"enabled":true},
               "domain_resolver":{"server":"bootstrap"}},
              {"type":"direct","tag":"direct"}
            ]
        """.trimIndent()
        val route = """{"final":"proxy","default_domain_resolver":"bootstrap"}"""
        accept(
            config(
                dns(
                    dnsServer("udp", "bootstrap", """"server":"1.1.1.1""""),
                    dnsServer("https", "remote", """"server":"1.1.1.1","detour":"proxy""""),
                    final = "remote",
                ),
                outbounds = outbounds,
                route = route,
            )
        )
    }

    @Test
    fun acceptsSecureEndpointDnsServers() {
        accept(
            config(
                dns(dnsServer("tailscale", "remote", """"endpoint":"ts""""), final = "remote"),
                endpoints = """[{"type":"tailscale","tag":"ts"}]""",
            )
        )
        accept(
            config(
                dns(dnsServer("openconnect", "remote", """"endpoint":"oc""""), final = "remote"),
                endpoints = """[{"type":"openconnect","tag":"oc","server":"vpn.example"}]""",
            )
        )
        accept(
            config(
                dns(dnsServer("openvpn", "remote", """"endpoint":"ovpn""""), final = "remote"),
                endpoints = """[{"type":"openvpn-client","tag":"ovpn","mode":"tls","tls":{}}]""",
            )
        )
    }

    @Test
    fun acceptsDetourToSecureEndpointAndSelector() {
        accept(
            config(
                dns(dnsServer("udp", "remote", """"server":"1.1.1.1","detour":"wg""""), final = "remote"),
                endpoints = """[{"type":"wireguard","tag":"wg"}]""",
            )
        )
        val outbounds = """
            [
              {"type":"vless","tag":"a","tls":{"enabled":true}},
              {"type":"trojan","tag":"b","tls":{"enabled":true}},
              {"type":"selector","tag":"select","outbounds":["a","b"],"default":"a"},
              {"type":"direct","tag":"direct"}
            ]
        """.trimIndent()
        accept(
            config(
                dns(dnsServer("https", "remote", """"server":"1.1.1.1","detour":"select""""), final = "remote"),
                outbounds = outbounds,
                route = """{"final":"select"}""",
            )
        )
    }

    @Test
    fun acceptsBlockDetourAsFailClosed() {
        accept(
            config(
                dns(dnsServer("udp", "remote", """"server":"1.1.1.1","detour":"block""""), final = "remote"),
                outbounds = """[{"type":"block","tag":"block"}]""",
                route = """{"final":"block"}""",
            )
        )
    }

    @Test
    fun acceptsNonEgressDnsRuleActions() {
        accept(
            config(
                dns(
                    dnsServer("https", "remote", """"server":"1.1.1.1","detour":"proxy""""),
                    final = "remote",
                    rules = """[{"action":"reject"},{"action":"predefined","rcode":"NXDOMAIN"},{"action":"route-options","disable_cache":true}]""",
                )
            )
        )
    }

    @Test
    fun acceptsLogicalDnsRuleWithSecureServer() {
        accept(
            config(
                dns(
                    dnsServer("https", "remote", """"server":"1.1.1.1","detour":"proxy""""),
                    final = "remote",
                    rules = """[{"type":"logical","mode":"or","rules":[{"domain":["a"]},{"domain":["b"]}],"action":"route","server":"remote"}]""",
                )
            )
        )
    }

    @Test
    fun acceptsNonTunConfigWithoutDnsBecauseServiceRejectsItSeparately() {
        accept("""{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"route":{"final":"proxy"}}""")
    }

    @Test
    fun rejectsTunConfigWithoutDns() {
        reject(config(dns = null))
    }

    @Test
    fun rejectsEmptyDnsServers() {
        reject(config("""{"servers":[],"final":""}"""))
        reject(config("""{"servers":[]}"""))
    }

    @Test
    fun rejectsLocalDhcpMdnsAndResolvedAsQueryServing() {
        for (type in listOf("local", "dhcp", "mdns", "resolved")) {
            reject(config(dns(dnsServer(type, "remote"), final = "remote")))
        }
    }

    @Test
    fun rejectsNetworkDnsServerWithoutDetour() {
        for (type in listOf("udp", "tcp", "tls", "https", "quic", "h3")) {
            reject(config(dns(dnsServer(type, "remote", """"server":"1.1.1.1""""), final = "remote")))
        }
    }

    @Test
    fun rejectsNetworkDnsServerWithMissingServerAddress() {
        reject(config(dns(dnsServer("udp", "remote", """"detour":"proxy""""), final = "remote")))
    }

    @Test
    fun rejectsDnsServerDetourToDirect() {
        reject(
            config(
                dns(dnsServer("udp", "remote", """"server":"1.1.1.1","detour":"direct""""), final = "remote")
            )
        )
    }

    @Test
    fun rejectsDnsServerDetourToPlaintextOrSocksOutbound() {
        reject(
            config(
                dns(dnsServer("udp", "remote", """"server":"1.1.1.1","detour":"socks""""), final = "remote"),
                outbounds = """[{"type":"socks","tag":"socks"},{"type":"vless","tag":"proxy","tls":{"enabled":true}}]""",
            )
        )
        reject(
            config(
                dns(dnsServer("udp", "remote", """"server":"1.1.1.1","detour":"plain-http""""), final = "remote"),
                outbounds = """[{"type":"http","tag":"plain-http"},{"type":"vless","tag":"proxy","tls":{"enabled":true}}]""",
            )
        )
        reject(
            config(
                dns(dnsServer("udp", "remote", """"server":"1.1.1.1","detour":"plain-vless""""), final = "remote"),
                outbounds = """[{"type":"vless","tag":"plain-vless"},{"type":"vless","tag":"proxy","tls":{"enabled":true}}]""",
            )
        )
    }

    @Test
    fun rejectsDnsRuleRoutingToUnsafeServer() {
        reject(
            config(
                dns(
                    dnsServer("https", "remote", """"server":"1.1.1.1","detour":"proxy""""),
                    dnsServer("local", "local-dns"),
                    final = "remote",
                    rules = """[{"domain":["example.com"],"action":"route","server":"local-dns"}]""",
                )
            )
        )
        reject(
            config(
                dns(
                    dnsServer("https", "remote", """"server":"1.1.1.1","detour":"proxy""""),
                    dnsServer("udp", "plain", """"server":"1.1.1.1""""),
                    final = "remote",
                    rules = """[{"domain":["example.com"],"action":"evaluate","server":"plain"}]""",
                )
            )
        )
        reject(
            config(
                dns(
                    dnsServer("https", "remote", """"server":"1.1.1.1","detour":"proxy""""),
                    final = "remote",
                    rules = """[{"domain":["example.com"],"action":"route"}]""",
                )
            )
        )
    }

    @Test
    fun rejectsEndpointDnsWithWrongOrMissingEndpoint() {
        reject(
            config(
                dns(dnsServer("tailscale", "remote", """"endpoint":"wg""""), final = "remote"),
                endpoints = """[{"type":"wireguard","tag":"wg"}]""",
            )
        )
        reject(config(dns(dnsServer("tailscale", "remote"), final = "remote")))
        reject(
            config(
                dns(dnsServer("openvpn", "remote", """"endpoint":"oc""""), final = "remote"),
                endpoints = """[{"type":"openconnect","tag":"oc","server":"vpn.example"}]""",
            )
        )
    }

    @Test
    fun rejectsTunWithoutAutoRouteOrWithDisabledDnsMode() {
        reject(config(secureDns(), tun = tun(autoRoute = false)))
        reject(config(secureDns(), tun = tun(dnsMode = "disabled")))
        reject(config(secureDns(), tun = tun(dnsMode = "off")))
    }

    @Test
    fun rejectsTunWithNonBooleanAutoRouteOrNonStringDnsMode() {
        reject(config(secureDns(), tun = tun(autoRouteLiteral = """"true"""")))
        reject(config(secureDns(), tun = tun(dnsModeLiteral = "1")))
    }

    @Test
    fun acceptsNativeAndHijackDnsModes() {
        accept(config(secureDns(), tun = tun(dnsMode = "native")))
        accept(config(secureDns(), tun = tun(dnsMode = "hijack")))
        accept(config(secureDns(), tun = tun(dnsMode = null)))
    }

    @Test
    fun rejectsTunWithoutUsableAddress() {
        reject(config(secureDns(), tun = tun(address = null)))
        reject(config(secureDns(), tun = tun(address = """"172.19.0.1/32"""")))
    }

    @Test
    fun acceptsDerivedDnsAddressAndExplicitAddressInsideTunPrefix() {
        accept(config(secureDns(), tun = tun(address = """"172.19.0.1/30"""")))
        accept(config(secureDns(), tun = tun(address = """"172.19.0.1/30"""", dnsAddress = """"172.19.0.2"""")))
        accept(config(secureDns(), tun = tun(address = """"172.19.0.1/30"""", dnsAddress = """[]""")))
    }

    @Test
    fun rejectsExplicitDnsAddressOutsideTunPrefix() {
        reject(config(secureDns(), tun = tun(address = """"172.19.0.1/30"""", dnsAddress = """"8.8.8.8"""")))
        reject(config(secureDns(), tun = tun(address = """"172.19.0.1/30"""", dnsAddress = """"1.1.1.1","172.19.0.2"""")))
    }

    @Test
    fun acceptsDeprecatedInet4AddressField() {
        val legacyTun = """
            {"type":"tun","tag":"tun-in","inet4_address":["172.19.0.1/30"],
             "auto_route":true,"strict_route":true,"stack":"system"}
        """.trimIndent()
        accept(config(secureDns(), tun = legacyTun))
    }

    @Test
    fun rejectsMalformedJsonAndDuplicateKeys() {
        reject("{ not a sing-box document")
        reject("""{"outbounds":[{"type":"vless","tls":{"enabled":false},"tls":{"enabled":true}}]}""")
    }

    private fun accept(config: String) {
        SingBoxConfigSecurityValidator.requireSecureDns(config)
    }

    private fun reject(config: String) {
        val result = runCatching { SingBoxConfigSecurityValidator.requireSecureDns(config) }
        assertTrue("config must be rejected: $config", result.isFailure)
    }

    private fun config(
        dns: String?,
        tun: String = DEFAULT_TUN,
        outbounds: String = DEFAULT_OUTBOUNDS,
        endpoints: String? = null,
        route: String = """{"final":"proxy"}""",
    ): String {
        val dnsField = if (dns == null) "" else """"dns":$dns,"""
        val endpointsField = if (endpoints == null) "" else """"endpoints":$endpoints,"""
        return """{$dnsField"inbounds":[$tun],$endpointsField"outbounds":$outbounds,"route":$route}"""
    }

    private fun dns(vararg servers: String, final: String? = null, rules: String? = null): String {
        val fields = ArrayList<String>()
        fields.add(""""servers":[${servers.joinToString(",")}]""")
        if (final != null) fields.add(""""final":"$final"""")
        if (rules != null) fields.add(""""rules":$rules""")
        return "{${fields.joinToString(",")}}"
    }

    private fun dnsServer(type: String, tag: String, extra: String = ""): String {
        val suffix = if (extra.isBlank()) "" else ",$extra"
        return """{"type":"$type","tag":"$tag"$suffix}"""
    }

    private fun secureDns(): String = dns(
        dnsServer("https", "remote", """"server":"1.1.1.1","detour":"proxy""""),
        final = "remote",
    )

    private fun tun(
        address: String? = DEFAULT_ADDRESS,
        autoRoute: Boolean = true,
        autoRouteLiteral: String? = null,
        dnsMode: String? = null,
        dnsModeLiteral: String? = null,
        dnsAddress: String? = null,
    ): String {
        val fields = ArrayList<String>()
        fields.add(""""type":"tun"""")
        fields.add(""""tag":"tun-in"""")
        if (address != null) fields.add(""""address":[$address]""")
        fields.add(
            if (autoRouteLiteral != null) {
                """"auto_route":$autoRouteLiteral"""
            } else {
                """"auto_route":$autoRoute"""
            }
        )
        if (dnsMode != null) fields.add(""""dns_mode":"$dnsMode"""")
        if (dnsModeLiteral != null) fields.add(""""dns_mode":$dnsModeLiteral""")
        if (dnsAddress != null) {
            fields.add(""""dns_address":${if (dnsAddress == "[]") "[]" else "[$dnsAddress]"}""")
        }
        fields.add(""""strict_route":true""")
        fields.add(""""stack":"system"""")
        return "{${fields.joinToString(",")}}"
    }

    private companion object {
        const val DEFAULT_ADDRESS = """"172.19.0.1/30","fdfe:dcba:9876::1/126""""
        const val DEFAULT_TUN =
            """{"type":"tun","tag":"tun-in","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"],"auto_route":true,"strict_route":true,"stack":"system"}"""
        const val DEFAULT_OUTBOUNDS =
            """[{"type":"vless","tag":"proxy","tls":{"enabled":true}},{"type":"direct","tag":"direct"}]"""
    }
}
