package ir.customer.vpn.config

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Base64

class SubscriptionParserTest {
    @Test
    fun classifiesSupportedShareLinkSchemes() {
        val result = SubscriptionParser.parse(
            "vless://user@example.com:443?security=tls#test\n" +
                "trojan://secret@example.org:443#backup\n" +
                "hysteria2://secret@example.net:443#fast"
        )
        assertTrue(result is SubscriptionContent.ShareLinks)
        val links = (result as SubscriptionContent.ShareLinks).servers
        assertEquals(
            listOf(ProtocolFamily.VLESS, ProtocolFamily.TROJAN, ProtocolFamily.HYSTERIA2),
            links.map { it.protocol }
        )
    }

    @Test
    fun decodesBase64SubscriptionText() {
        val plain = "vless://user@example.com:443#test\ntrojan://secret@example.org:443#backup"
        val encoded = Base64.getEncoder().encodeToString(plain.toByteArray())
        val result = SubscriptionParser.parse(encoded)
        assertTrue(result is SubscriptionContent.ShareLinks)
        assertEquals(2, (result as SubscriptionContent.ShareLinks).servers.size)
    }

    @Test
    fun recognizesSingBoxJsonWithoutEchoingCredentials() {
        val json = """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}]}"""
        val result = SubscriptionParser.parse(json)
        assertTrue(result is SubscriptionContent.SingBoxJson)
    }

    @Test
    fun decodesBase64EncodedSingBoxJsonWithoutShareLinks() {
        val json = """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}]}"""
        val encoded = Base64.getEncoder().encodeToString(json.toByteArray())
        val result = SubscriptionParser.parse(encoded)
        assertTrue(result is SubscriptionContent.SingBoxJson)
    }

    @Test
    fun rejectsNonObjectInboundEntries() {
        assertRejected("""{"outbounds":[{"type":"direct"}],"inbounds":["bad"]}""")
    }

    @Test
    fun rejectsMalformedDnsServerEntries() {
        assertRejected("""{"outbounds":[{"type":"direct"}],"dns":{"servers":[{"tag":"dns"}]}}""")
    }

    @Test
    fun rejectsDuplicateOutboundTags() {
        assertRejected("""{"outbounds":[{"type":"direct","tag":"same"},{"type":"block","tag":"same"}]}""")
    }

    @Test
    fun rejectsNonArrayRouteRules() {
        assertRejected("""{"outbounds":[{"type":"direct"}],"route":{"rules":{}}}""")
    }

    @Test
    fun acceptsOptionalSectionsWhenTheirShapesAreValid() {
        val json = """{"inbounds":[{"type":"tun","tag":"tun-in","address":["172.19.0.1/30"],"auto_route":true}],"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}},{"type":"direct","tag":"direct"}],"dns":{"servers":[{"type":"https","tag":"dns","server":"1.1.1.1","detour":"proxy"}],"final":"dns"},"route":{"rules":[],"final":"proxy"}}"""
        assertTrue(SubscriptionParser.parse(json) is SubscriptionContent.SingBoxJson)
    }


    @Test
    fun rejectsDuplicateTopLevelJsonKeys() {
        assertRejected("""{"outbounds":[{"type":"direct"}],"outbounds":[{"type":"block"}]}""")
    }

    @Test
    fun rejectsDuplicateNestedJsonKeysIncludingEscapedKeySpellings() {
        assertRejected("""{"outbounds":[{"type":"direct","t\u0079pe":"block"}]}""")
    }

    @Test
    fun rejectsPlaintextVlessSingBoxJson() {
        assertRejected("""{"outbounds":[{"type":"vless","tag":"proxy"}]}""")
        assertRejected(
            """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":false}}]}"""
        )
    }

    @Test
    fun rejectsPlaintextTrojanAndUnencryptedVmessSingBoxJson() {
        assertRejected("""{"outbounds":[{"type":"trojan","tag":"proxy"}]}""")
        assertRejected(
            """{"outbounds":[{"type":"vmess","tag":"proxy","security":"none"}]}"""
        )
    }

    @Test
    fun acceptsEndpointOnlySingBoxJson() {
        val json = """{"outbounds":[],"endpoints":[{"type":"wireguard","tag":"wg"}],"route":{"final":"wg"}}"""
        assertTrue(SubscriptionParser.parse(json) is SubscriptionContent.SingBoxJson)
        val nullOutbounds = """{"outbounds":null,"endpoints":[{"type":"wireguard","tag":"wg"}],"route":{"final":"wg"}}"""
        assertTrue(SubscriptionParser.parse(nullOutbounds) is SubscriptionContent.SingBoxJson)
    }

    @Test
    fun rejectsEmptyOutboundsWithoutEndpoints() {
        assertRejected("""{"outbounds":[]}""")
        assertRejected("""{"inbounds":[]}""")
    }

    @Test
    fun acceptsEncryptedVlessSingBoxJson() {
        val json = """{"outbounds":[{"type":"vless","tag":"proxy","tls":{"enabled":true}}]}"""
        assertTrue(SubscriptionParser.parse(json) is SubscriptionContent.SingBoxJson)
    }

    private fun assertRejected(json: String) {
        try {
            SubscriptionParser.parse(json)
            fail("Expected malformed sing-box JSON to be rejected")
        } catch (_: SubscriptionParseException) {
            // Expected: parser rejects malformed structure without exposing payload data.
        }
    }
}
