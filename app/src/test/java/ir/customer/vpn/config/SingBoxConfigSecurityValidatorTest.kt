package ir.customer.vpn.config

import org.junit.Assert.assertTrue
import org.junit.Test

class SingBoxConfigSecurityValidatorTest {
    // Positive: secure payload protocols and TLS semantics.

    @Test
    fun acceptsVlessWithTls() {
        accept("""{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}]}""")
    }

    @Test
    fun acceptsVlessWithReality() {
        accept(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true,"reality":{"enabled":true}}}]}"""
        )
    }

    @Test
    fun acceptsTrojanWithTls() {
        accept("""{"outbounds":[{"type":"trojan","tag":"proxy","tls":{"enabled":true}}]}""")
    }

    @Test
    fun acceptsVmessWithDefaultEncryption() {
        accept("""{"outbounds":[{"type":"vmess","tag":"proxy"}]}""")
    }

    @Test
    fun acceptsVmessWithExplicitNoneWhenTlsIsEnabled() {
        accept(
            """{"outbounds":[{"type":"vmess","tag":"proxy","security":"none","tls":{"enabled":true}}]}"""
        )
    }

    @Test
    fun acceptsShadowsocksBecauseEncryptionIsPartOfTheProtocol() {
        accept(
            """{"outbounds":[{"type":"shadowsocks","tag":"proxy","method":"aes-128-gcm"}]}"""
        )
    }

    @Test
    fun acceptsTlsRequiredProtocols() {
        for (type in listOf("hysteria", "hysteria2", "tuic", "anytls", "naive")) {
            accept(
                """{"outbounds":[{"type":"$type","tag":"proxy","tls":{"enabled":true}}]}"""
            )
        }
    }

    @Test
    fun acceptsEncryptedOutboundsWithBuiltInSecurity() {
        accept("""{"outbounds":[{"type":"snell","tag":"proxy","version":4,"psk":"secret"}]}""")
        accept("""{"outbounds":[{"type":"ssh","tag":"proxy"}]}""")
        accept("""{"outbounds":[{"type":"tor","tag":"proxy"}]}""")
    }

    @Test
    fun acceptsHttpProxyOnlyWithTls() {
        accept(
            """{"outbounds":[{"type":"http","tag":"proxy","tls":{"enabled":true}}]}"""
        )
    }

    @Test
    fun acceptsVlessTlsWithDirectDetour() {
        accept(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true},"detour":"direct"},{"type":"direct","tag":"direct"}],"route":{"final":"proxy"}}"""
        )
    }

    @Test
    fun acceptsVlessTlsWithUnusedDirectOutbound() {
        accept(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}},{"type":"direct","tag":"direct"}],"route":{"final":"proxy"}}"""
        )
    }

    @Test
    fun acceptsShadowTlsAsTransportDetour() {
        accept(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true},"detour":"shadow"},{"type":"shadowtls","tag":"shadow","tls":{"enabled":true}}],"route":{"final":"proxy"}}"""
        )
    }

    @Test
    fun acceptsSecureVlessOverPlainSocksDetour() {
        // SOCKS is never a safe payload egress, but detour is only the transport path.
        accept(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true},"detour":"socks"},{"type":"socks","tag":"socks"}],"route":{"final":"proxy"}}"""
        )
    }

    @Test
    fun acceptsExplicitEmptyFinalAndRouteAction() {
        accept(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"route":{"final":"","rules":[{"domain":["a"],"action":"","outbound":"proxy"}]}}"""
        )
    }

    @Test
    fun acceptsSelectorWhenEverySelectableMemberIsSafe() {
        accept(
            """{"outbounds":[{"type":"vless","tag":"a","tls":{"enabled":true}},{"type":"trojan","tag":"b","tls":{"enabled":true}},{"type":"selector","tag":"select","outbounds":["a","b"],"default":"b"}],"route":{"final":"select"}}"""
        )
    }

    @Test
    fun acceptsSelectorWithSecureEndpointMember() {
        accept(
            """{"outbounds":[{"type":"selector","tag":"select","outbounds":["wg"]}],"endpoints":[{"type":"wireguard","tag":"wg"}],"route":{"final":"select"}}"""
        )
    }

    @Test
    fun acceptsUrltestWhenEveryMemberIsSafe() {
        accept(
            """{"outbounds":[{"type":"vless","tag":"a","tls":{"enabled":true}},{"type":"vless","tag":"b","tls":{"enabled":true}},{"type":"urltest","tag":"auto","outbounds":["a","b"]}],"route":{"final":"auto"}}"""
        )
    }

    @Test
    fun acceptsBlockAsFailClosedEgress() {
        accept("""{"outbounds":[{"type":"block","tag":"block"}],"route":{"final":"block"}}""")
    }

    @Test
    fun acceptsSafeRouteRulesAndNonEgressActions() {
        accept(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}},{"type":"direct","tag":"direct"}],"route":{"final":"proxy","rules":[{"domain":["a"],"action":"route","outbound":"proxy"},{"domain":["b"],"action":"reject"},{"domain":["c"],"action":"route-options","override_port":443},{"domain":["d"],"action":"bypass"},{"protocol":"dns","action":"hijack-dns"},{"action":"sniff"}]}}"""
        )
    }

    @Test
    fun acceptsLogicalRuleWithSafeOutbound() {
        accept(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"route":{"final":"proxy","rules":[{"type":"logical","mode":"or","rules":[{"domain":["a"]},{"domain":["b"]}],"action":"route","outbound":"proxy"}]}}"""
        )
    }

    @Test
    fun acceptsEndpointOnlyConfigWithExplicitSecureFinal() {
        accept(
            """{"outbounds":[],"endpoints":[{"type":"wireguard","tag":"wg"}],"route":{"final":"wg"}}"""
        )
        accept(
            """{"endpoints":[{"type":"wireguard","tag":"wg"}],"route":{"final":"wg"}}"""
        )
        accept(
            """{"outbounds":null,"endpoints":[{"type":"wireguard","tag":"wg"}],"route":{"final":"wg"}}"""
        )
    }

    @Test
    fun acceptsEndpointTypes() {
        accept(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"endpoints":[{"type":"wireguard","tag":"wg"},{"type":"tailscale","tag":"ts"},{"type":"openconnect","tag":"oc","server":"vpn.example"},{"type":"openvpn-client","tag":"ovpn","server":"vpn.example","tls":{}}],"route":{"final":"proxy"}}"""
        )
    }

    @Test
    fun acceptsOpenVpnStaticKeyWithExplicitCipher() {
        accept(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"endpoints":[{"type":"openvpn-client","tag":"ovpn","mode":"static_key","static_key":["key"],"cipher":"AES-256-CBC"}],"route":{"final":"proxy"}}"""
        )
    }

    @Test
    fun acceptsOutboundDomainResolverThatReferencesConfiguredDns() {
        accept(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true},"domain_resolver":{"server":"dns-bootstrap"}},{"type":"direct","tag":"direct"}],"route":{"final":"proxy"},"dns":{"servers":[{"type":"udp","tag":"dns-bootstrap","server":"1.1.1.1"},{"type":"https","tag":"dns-remote","server":"1.1.1.1","detour":"proxy"}],"final":"dns-remote"}}"""
        )
    }

    @Test
    fun rejectsUnknownOutboundDomainResolver() {
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true},"domain_resolver":"missing"}],"route":{"final":"proxy"}}"""
        )
    }

    @Test
    fun dnsEgressIsNotTreatedAsPayloadEgress() {
        // Bootstrap and direct DNS detours may leak DNS, but this policy only validates
        // payload egress. Do not claim DNS leaks are solved.
        accept(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}},{"type":"direct","tag":"direct"}],"route":{"final":"proxy","default_domain_resolver":"dns-bootstrap"},"dns":{"servers":[{"type":"udp","tag":"dns-bootstrap","server":"1.1.1.1"},{"type":"https","tag":"dns-remote","server":"1.1.1.1","detour":"direct"}],"final":"dns-remote"}}"""
        )
    }

    @Test
    fun rejectsRouteResolveUsingUnsafeDnsServers() {
        val prefix =
            """{"inbounds":[{"type":"tun","tag":"tun-in","address":["172.19.0.1/30"],"auto_route":true}],"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"route":{"final":"proxy","rules":[{"domain":["example.com"],"action":"resolve","server":"unsafe"}]},"dns":{"servers":[{"type":"https","tag":"remote","server":"1.1.1.1","detour":"proxy"},"""
        val suffix = """],"final":"remote"}}"""
        dnsReject(prefix + """{"type":"local","tag":"unsafe"}""" + suffix)
        dnsReject(prefix + """{"type":"udp","tag":"unsafe","server":"1.1.1.1"}""" + suffix)
    }

    @Test
    fun acceptsRouteResolveUsingSecureDnsServer() {
        dnsAccept(
            """{"inbounds":[{"type":"tun","tag":"tun-in","address":["172.19.0.1/30"],"auto_route":true}],"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"route":{"final":"proxy","rules":[{"domain":["example.com"],"action":"resolve","server":"remote"}]},"dns":{"servers":[{"type":"https","tag":"remote","server":"1.1.1.1","detour":"proxy"}],"final":"remote"}}"""
        )
    }

    // Negative: every known payload-egress bypass.

    @Test
    fun rejectsOutboundsThatAreOnlyDirect() {
        reject("""{"outbounds":[{"type":"direct","tag":"direct"}]}""")
    }

    @Test
    fun rejectsEmptyOrMissingOutboundsWithoutSecureFinal() {
        reject("""{"outbounds":[]}""")
        reject("""{"inbounds":[]}""")
    }

    @Test
    fun rejectsRouteFinalDirect() {
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}},{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"""
        )
    }

    @Test
    fun rejectsGeoDownloadDetourToDirect() {
        val base =
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}},{"type":"direct","tag":"direct"}],"route":{"final":"proxy","geoip":{"download_detour":"direct"}}}"""
        reject(base)
        reject(base.replace("geoip", "geosite"))
    }

    @Test
    fun acceptsGeoDownloadDetourToSecureProxy() {
        accept(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}},{"type":"direct","tag":"direct"}],"route":{"final":"proxy","geoip":{"download_detour":"proxy"}}}"""
        )
    }

    @Test
    fun rejectsOmittedFinalWhenDirectIsTheFirstOutbound() {
        reject(
            """{"outbounds":[{"type":"direct","tag":"direct"},{"type":"vless","tag":"proxy","tls":{"enabled":true}}]}"""
        )
    }

    @Test
    fun rejectsRouteRulesTargetingDirect() {
        val base =
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}},{"type":"direct","tag":"direct"}],"route":{"final":"proxy","rules":"""
        reject(base + """[{"action":"route","outbound":"direct"}]}}""")
        reject(base + """[{"domain":["example.com"],"outbound":"direct"}]}}""")
        reject(base + """[{"action":"bypass","outbound":"direct"}]}}""")
        reject(
            base + """[{"type":"logical","mode":"or","rules":[{"domain":["a"]},{"domain":["b"]}],"outbound":"direct"}]}}"""
        )
    }

    @Test
    fun rejectsSelectorThatCanSelectDirect() {
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}},{"type":"direct","tag":"direct"},{"type":"selector","tag":"select","outbounds":["proxy","direct"],"default":"direct"}]}"""
        )
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}},{"type":"direct","tag":"direct"},{"type":"selector","tag":"select","outbounds":["proxy","direct"],"default":"proxy"}]}"""
        )
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}},{"type":"direct","tag":"direct"},{"type":"selector","tag":"select","outbounds":["direct"]}],"route":{"final":"select"}}"""
        )
    }

    @Test
    fun rejectsSelectorDefaultOutsideMembers() {
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}},{"type":"selector","tag":"select","outbounds":["proxy"],"default":"direct"}],"route":{"final":"select"}}"""
        )
    }

    @Test
    fun rejectsSelectorCycle() {
        reject(
            """{"outbounds":[{"type":"selector","tag":"a","outbounds":["b"]},{"type":"selector","tag":"b","outbounds":["a"]}]}"""
        )
    }

    @Test
    fun rejectsUrltestDefaultDirect() {
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}},{"type":"direct","tag":"direct"},{"type":"urltest","tag":"auto","outbounds":["proxy"],"default":"direct"}],"route":{"final":"auto"}}"""
        )
    }

    @Test
    fun rejectsUrltestThatCanSelectDirect() {
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}},{"type":"direct","tag":"direct"},{"type":"urltest","tag":"auto","outbounds":["proxy","direct"]}],"route":{"final":"auto"}}"""
        )
    }

    @Test
    fun rejectsSocksOutbound() {
        reject("""{"outbounds":[{"type":"socks","tag":"socks"}],"route":{"final":"socks"}}""")
    }

    @Test
    fun rejectsPlainHttpOutbound() {
        reject("""{"outbounds":[{"type":"http","tag":"http"}],"route":{"final":"http"}}""")
        reject(
            """{"outbounds":[{"type":"http","tag":"http","tls":{"enabled":false}}],"route":{"final":"http"}}"""
        )
    }

    @Test
    fun rejectsBridgeAndUnknownOutboundTypes() {
        reject("""{"outbounds":[{"type":"bridge","tag":"bridge"}],"route":{"final":"bridge"}}""")
        reject("""{"outbounds":[{"type":"unknown","tag":"x"}],"route":{"final":"x"}}""")
        reject("""{"outbounds":[{"type":"dns","tag":"x"}],"route":{"final":"x"}}""")
        reject("""{"outbounds":[{"type":"wireguard","tag":"x"}],"route":{"final":"x"}}""")
    }

    @Test
    fun rejectsUnknownAndServerOnlyEndpointTypes() {
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"endpoints":[{"type":"unknown","tag":"e"}],"route":{"final":"proxy"}}"""
        )
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"endpoints":[{"type":"openvpn-server","tag":"e"}],"route":{"final":"proxy"}}"""
        )
    }

    @Test
    fun rejectsPlaintextVlessTrojanAndVmess() {
        reject("""{"outbounds":[{"type":"vless","tag":"proxy"}]}""")
        reject("""{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":false}}]}""")
        reject("""{"outbounds":[{"type":"trojan","tag":"proxy"}]}""")
        reject("""{"outbounds":[{"type":"vmess","tag":"proxy","security":"none"}]}""")
        reject("""{"outbounds":[{"type":"vmess","tag":"proxy","security":"zero"}]}""")
    }

    @Test
    fun rejectsNonBooleanTlsEnabled() {
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":"true"}}]}"""
        )
    }

    @Test
    fun rejectsShadowsocksWithoutEncryption() {
        reject(
            """{"outbounds":[{"type":"shadowsocks","tag":"proxy","method":"none"}]}"""
        )
        reject("""{"outbounds":[{"type":"shadowsocks","tag":"proxy"}]}""")
    }

    @Test
    fun rejectsTlsRequiredProtocolsWithoutTls() {
        for (type in listOf("hysteria", "hysteria2", "tuic", "anytls", "naive")) {
            reject("""{"outbounds":[{"type":"$type","tag":"proxy"}]}""")
        }
    }

    @Test
    fun rejectsShadowTlsAsPayloadEgress() {
        reject(
            """{"outbounds":[{"type":"shadowtls","tag":"shadow","tls":{"enabled":true}}],"route":{"final":"shadow"}}"""
        )
    }

    @Test
    fun rejectsUnknownFinalAndDetourReferences() {
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"route":{"final":"missing"}}"""
        )
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true},"detour":"missing"}]}"""
        )
    }

    @Test
    fun rejectsCyclesThatCrossDnsAndProxyDependencies() {
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true},"domain_resolver":"remote-dns"}],"dns":{"servers":[{"type":"https","tag":"remote-dns","server":"1.1.1.1","detour":"proxy"}],"final":"remote-dns"}}"""
        )
    }

    @Test
    fun rejectsDetourAndGroupCycles() {
        reject(
            """{"outbounds":[{"type":"vless","tag":"a","tls":{"enabled":true},"detour":"b"},{"type":"vless","tag":"b","tls":{"enabled":true},"detour":"a"}]}"""
        )
        reject(
            """{"outbounds":[{"type":"selector","tag":"s","outbounds":["a"]},{"type":"vless","tag":"a","tls":{"enabled":true},"detour":"s"}]}"""
        )
    }

    @Test
    fun rejectsDuplicateAndMalformedNodeEntries() {
        reject(
            """{"outbounds":[{"type":"vless","tag":"same","tls":{"enabled":true}},{"type":"block","tag":"same"}]}"""
        )
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"endpoints":[{"type":"wireguard","tag":"same"},{"type":"tailscale","tag":"same"}]}"""
        )
        reject(
            """{"outbounds":[{"type":"vless","tag":"same","tls":{"enabled":true}}],"endpoints":[{"type":"wireguard","tag":"same"}]}"""
        )
        reject("""{"outbounds":["direct"]}""")
        reject("""{"outbounds":[{"type":"vless","tls":{"enabled":true}}]}""")
        reject("""{"outbounds":[{"type":1,"tag":"x"}]}""")
    }

    @Test
    fun rejectsEmptyLogicalRuleChildren() {
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"route":{"final":"proxy","rules":[{"type":"logical","mode":"or","rules":[],"action":"route","outbound":"proxy"}]}}"""
        )
    }

    @Test
    fun rejectsMalformedRouteRules() {
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"route":{"rules":{}}}"""
        )
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"route":{"rules":["x"]}}"""
        )
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"route":{"rules":[{"action":"teleport"}]}}"""
        )
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"route":{"rules":[{"action":"route"}]}}"""
        )
    }

    @Test
    fun rejectsOpenVpnClientWithoutConfirmedEncryption() {
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"endpoints":[{"type":"openvpn-client","tag":"ovpn","mode":"tls"}],"route":{"final":"proxy"}}"""
        )
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"endpoints":[{"type":"openvpn-client","tag":"ovpn","mode":"static_key","static_key":["key"],"cipher":"none"}],"route":{"final":"proxy"}}"""
        )
    }

    @Test
    fun rejectsOpenVpnClientModeConflictsAndPlainDataCiphers() {
        val base =
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"endpoints":["""
        val tail = """],"route":{"final":"proxy"}}"""
        reject(base + """{"type":"openvpn-client","tag":"ovpn","mode":"tls","tls":{},"cipher":"AES-256-CBC"}""" + tail)
        reject(base + """{"type":"openvpn-client","tag":"ovpn","mode":"static_key","static_key":["key"],"cipher":"AES-256-CBC","tls":{}}""" + tail)
        reject(base + """{"type":"openvpn-client","tag":"ovpn","mode":"static_key","static_key":["key"],"cipher":"AES-256-CBC","data_ciphers":["AES-256-CBC"]}""" + tail)
        reject(base + """{"type":"openvpn-client","tag":"ovpn","mode":"tls","tls":{},"data_ciphers":["none"]}""" + tail)
    }

    @Test
    fun rejectsTlsCertificateVerificationDisabled() {
        for (type in listOf("vless", "trojan", "hysteria2", "tuic", "anytls", "naive")) {
            reject(
                """{"outbounds":[{"type":"$type","tag":"proxy","tls":{"enabled":true,"insecure":true}}]}"""
            )
        }
        reject(
            """{"outbounds":[{"type":"http","tag":"proxy","tls":{"enabled":true,"insecure":true}}]}"""
        )
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true,"insecure":"true"}}]}"""
        )
        reject(
            """{"outbounds":[{"type":"vmess","tag":"proxy","security":"auto","tls":{"enabled":true,"insecure":true}}]}"""
        )
    }

    @Test
    fun acceptsTlsWithCertificateVerificationEnabled() {
        accept(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true,"insecure":false}}]}"""
        )
    }

    @Test
    fun rejectsTlsVersionsBelow12() {
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true,"min_version":"1.1"}}]}"""
        )
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true,"max_version":"1.0"}}]}"""
        )
        reject(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true,"min_version":"1.4"}}]}"""
        )
    }

    @Test
    fun acceptsTls12And13() {
        accept(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true,"min_version":"1.2","max_version":"1.3"}}]}"""
        )
    }

    @Test
    fun rejectsShadowsocksLegacyUnauthenticatedCiphers() {
        for (method in listOf(
            "rc4-md5",
            "aes-128-cfb",
            "aes-256-cfb",
            "aes-128-ctr",
            "chacha20-ietf",
            "xchacha20",
        )) {
            reject(
                """{"outbounds":[{"type":"shadowsocks","tag":"proxy","method":"$method"}]}"""
            )
        }
    }

    @Test
    fun acceptsShadowsocksAeadCiphers() {
        for (method in listOf(
            "aes-128-gcm",
            "aes-192-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305",
        )) {
            accept(
                """{"outbounds":[{"type":"shadowsocks","tag":"proxy","method":"$method"}]}"""
            )
        }
    }

    @Test
    fun rejectsVmessLegacyCfbCipher() {
        reject(
            """{"outbounds":[{"type":"vmess","tag":"proxy","security":"aes-128-cfb"}]}"""
        )
        reject(
            """{"outbounds":[{"type":"vmess","tag":"proxy","security":"aes-128-cfb","tls":{"enabled":true}}]}"""
        )
    }

    @Test
    fun acceptsVmessAeadAndTlsBackedModes() {
        accept("""{"outbounds":[{"type":"vmess","tag":"proxy","security":"auto"}]}""")
        accept(
            """{"outbounds":[{"type":"vmess","tag":"proxy","security":"aes-128-gcm"}]}"""
        )
        accept(
            """{"outbounds":[{"type":"vmess","tag":"proxy","security":"chacha20-poly1305"}]}"""
        )
        accept(
            """{"outbounds":[{"type":"vmess","tag":"proxy","security":"zero","tls":{"enabled":true}}]}"""
        )
    }

    @Test
    fun rejectsOpenVpnWeakOrUnauthenticatedDataCiphers() {
        val base =
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"endpoints":["""
        val tail = """],"route":{"final":"proxy"}}"""
        for (cipher in listOf(
            "AES-256-CBC",
            "AES-128-CFB",
            "BF-CBC",
            "DES-EDE3-CBC",
            "NONE",
        )) {
            reject(
                base + """{"type":"openvpn-client","tag":"ovpn","mode":"tls","tls":{},"data_ciphers":["$cipher"]}""" + tail
            )
        }
        reject(
            base + """{"type":"openvpn-client","tag":"ovpn","mode":"tls","tls":{},"auth":"NONE"}""" + tail
        )
        reject(
            base + """{"type":"openvpn-client","tag":"ovpn","mode":"tls","tls":{},"auth":"MD5"}""" + tail
        )
    }

    @Test
    fun acceptsOpenVpnAeadDataCiphers() {
        val base =
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"endpoints":["""
        val tail = """],"route":{"final":"proxy"}}"""
        accept(
            base + """{"type":"openvpn-client","tag":"ovpn","mode":"tls","tls":{},"data_ciphers":["AES-256-GCM","AES-128-GCM","CHACHA20-POLY1305"]}""" + tail
        )
        accept(
            base + """{"type":"openvpn-client","tag":"ovpn","mode":"tls","tls":{},"cipher":"AES-256-GCM","auth":"SHA256"}""" + tail
        )
    }

    @Test
    fun rejectsOpenVpnInsecureCertificateProfileAndWeakStaticCipher() {
        val base =
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"endpoints":["""
        val tail = """],"route":{"final":"proxy"}}"""
        reject(
            base + """{"type":"openvpn-client","tag":"ovpn","mode":"tls","tls":{"certificate_profile":"insecure"}}""" + tail
        )
        reject(
            base + """{"type":"openvpn-client","tag":"ovpn","mode":"static_key","static_key":["key"],"cipher":"BF-CBC"}""" + tail
        )
        reject(
            base + """{"type":"openvpn-client","tag":"ovpn","mode":"static_key","static_key":["key"],"cipher":"AES-256-CBC","auth":"NONE"}""" + tail
        )
        accept(
            base + """{"type":"openvpn-client","tag":"ovpn","mode":"static_key","static_key":["key"],"cipher":"AES-256-CBC","auth":"SHA256"}""" + tail
        )
    }

    @Test
    fun rejectsOpenConnectInsecureCrypto() {
        val base =
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}],"endpoints":["""
        val tail = """],"route":{"final":"proxy"}}"""
        reject(
            base + """{"type":"openconnect","tag":"oc","server":"vpn.example","allow_insecure_crypto":true}""" + tail
        )
        reject(
            base + """{"type":"openconnect","tag":"oc","server":"vpn.example","tls":{"insecure":true}}""" + tail
        )
        accept(
            base + """{"type":"openconnect","tag":"oc","server":"vpn.example","allow_insecure_crypto":false,"tls":{"insecure":false}}""" + tail
        )
    }

    @Test
    fun rejectsDuplicateKeysInsteadOfChoosingOne() {
        reject(
            """{"outbounds":[{"type":"vless","tls":{"enabled":false},"tls":{"enabled":true}}]}"""
        )
    }

    @Test
    fun rejectsMalformedJson() {
        reject("{ not a sing-box document")
    }

    private fun dnsAccept(config: String) {
        SingBoxConfigSecurityValidator.requireSecureDns(config)
    }

    private fun dnsReject(config: String) {
        val result = runCatching {
            SingBoxConfigSecurityValidator.requireSecureDns(config)
        }
        assertTrue("DNS config must be rejected: $config", result.isFailure)
    }

    private fun accept(config: String) {
        SingBoxConfigSecurityValidator.requireEncryptedTunnel(config)
    }

    private fun reject(config: String) {
        val result = runCatching {
            SingBoxConfigSecurityValidator.requireEncryptedTunnel(config)
        }
        assertTrue("config must be rejected: $config", result.isFailure)
    }
}
