package ir.customer.vpn.config

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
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
    fun classifiesEveryDocumentedScheme() {
        val result = SubscriptionParser.parse(
            listOf(
                "vless://id@example.com:443",
                "vmess://payload",
                "trojan://secret@example.com:443",
                "ss://payload",
                "hysteria2://secret@example.com:443",
                "tuic://secret@example.com:443",
                "wireguard://payload",
                "socks5://example.com:1080",
                "http://example.com:8080"
            ).joinToString("\n")
        )
        assertTrue(result is SubscriptionContent.ShareLinks)
        assertEquals(
            listOf(
                ProtocolFamily.VLESS,
                ProtocolFamily.VMESS,
                ProtocolFamily.TROJAN,
                ProtocolFamily.SHADOWSOCKS,
                ProtocolFamily.HYSTERIA2,
                ProtocolFamily.TUIC,
                ProtocolFamily.WIREGUARD,
                ProtocolFamily.SOCKS,
                ProtocolFamily.HTTP
            ),
            (result as SubscriptionContent.ShareLinks).servers.map { it.protocol }
        )
    }

    @Test
    fun classifiesLinkWithSpacedDisplayNameFragment() {
        // java.net.URI rejects a raw space in the fragment. Classification must not
        // depend on full URI parsing, or a common "Country 01" label hides the link.
        val result = SubscriptionParser.parse(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls#Germany 01"
        )
        assertTrue(result is SubscriptionContent.ShareLinks)
        assertEquals(
            ProtocolFamily.VLESS,
            (result as SubscriptionContent.ShareLinks).servers.single().protocol
        )
    }

    @Test
    fun classifiesLinkWithPersianSpacedFragment() {
        val result = SubscriptionParser.parse(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443#سرور آلمان"
        )
        assertTrue(result is SubscriptionContent.ShareLinks)
    }

    @Test
    fun handlesCrlfSeparatedLinks() {
        val result = SubscriptionParser.parse(
            "vless://id@example.com:443\r\ntrojan://secret@example.org:443\r\n"
        )
        assertTrue(result is SubscriptionContent.ShareLinks)
        assertEquals(2, (result as SubscriptionContent.ShareLinks).servers.size)
    }

    @Test
    fun returnsUnsupportedForOnlyUnknownSchemes() {
        val result = SubscriptionParser.parse(
            "ssr://payload\nftp://example.com/file\nnot a link"
        )
        assertTrue(result is SubscriptionContent.Unsupported)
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
        val json = """{"outbounds":[{"type":"direct","tag":"direct"}]}"""
        val result = SubscriptionParser.parse(json)
        assertTrue(result is SubscriptionContent.SingBoxJson)
    }

    @Test
    fun decodesBase64EncodedSingBoxJsonWithoutShareLinks() {
        val json = """{"outbounds":[{"type":"direct","tag":"direct"}]}"""
        val encoded = Base64.getEncoder().encodeToString(json.toByteArray())
        val result = SubscriptionParser.parse(encoded)
        assertTrue(result is SubscriptionContent.SingBoxJson)
    }

    @Test
    fun stripsUtf8BomBeforeJsonParsing() {
        val json = """{"outbounds":[{"type":"direct","tag":"direct"}]}"""
        val result = SubscriptionParser.parse("\uFEFF$json")
        assertTrue(result is SubscriptionContent.SingBoxJson)
    }

    @Test
    fun stripsUtf8BomBeforeBase64Decoding() {
        val json = """{"outbounds":[{"type":"direct","tag":"direct"}]}"""
        val encoded = Base64.getEncoder().encodeToString(json.toByteArray())
        val result = SubscriptionParser.parse("\uFEFF$encoded")
        assertTrue(result is SubscriptionContent.SingBoxJson)
    }
}
