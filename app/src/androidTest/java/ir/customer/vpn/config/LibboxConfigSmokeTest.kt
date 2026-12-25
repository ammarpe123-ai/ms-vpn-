package ir.customer.vpn.config

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.SetupOptions
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Runs against the real Android native libbox artifact on an emulator/device.
 * This validates native config parsing only; it does not establish a VPN tunnel
 * or prove that internet traffic reaches the configured proxy.
 */
@RunWith(AndroidJUnit4::class)
class LibboxConfigSmokeTest {
    @Test
    fun convertedVlessConfigPassesNativeValidationAndContainsTunInbound() {
        val config = SubscriptionConverter.toSingBoxConfig(
            listOf(
                ServerLink(
                    ProtocolFamily.VLESS,
                    "vless://11111111-1111-4111-8111-111111111111@edge.example:443?security=tls&sni=edge.example&type=ws&host=edge.example&path=%2Fvpn"
                )
            )
        )

        Libbox.checkConfig(config)
        assertTrue("Converted config must contain a TUN inbound", Libbox.hasTunInbound(config))
    }

    @Test
    fun realityGrpcConfigPassesNativeValidation() {
        val config = SubscriptionConverter.toSingBoxConfig(
            listOf(
                ServerLink(
                    ProtocolFamily.VLESS,
                    "vless://11111111-1111-4111-8111-111111111111@edge.example:443" +
                        "?security=reality&sni=www.example.com&fp=chrome&pbk=${"A".repeat(43)}" +
                        "&sid=abcd&type=grpc&serviceName=tunnel"
                )
            )
        )

        Libbox.checkConfig(config)
        assertTrue("Converted config must contain a TUN inbound", Libbox.hasTunInbound(config))
    }

    @Test
    fun visionOverPlainTcpPassesNativeValidation() {
        val config = SubscriptionConverter.toSingBoxConfig(
            listOf(
                ServerLink(
                    ProtocolFamily.VLESS,
                    "vless://11111111-1111-4111-8111-111111111111@edge.example:443" +
                        "?security=tls&sni=edge.example&flow=xtls-rprx-vision"
                )
            )
        )

        Libbox.checkConfig(config)
        assertTrue("Converted config must contain a TUN inbound", Libbox.hasTunInbound(config))
    }

    @Test
    fun validConfigWithoutTunInboundIsRejectedByTheServicePredicate() {
        // CustomerVpnService refuses any config that passes checkConfig but has no TUN
        // inbound. Both native calls are real; no tunnel or server is involved.
        Libbox.checkConfig(SOCKS_ONLY_CONFIG)
        assertFalse(
            "A SOCKS-only config must not be treated as a VPN config",
            Libbox.hasTunInbound(SOCKS_ONLY_CONFIG)
        )
    }

    @Test
    fun malformedConfigIsRejectedByNativeValidation() {
        assertThrows(Throwable::class.java) {
            Libbox.checkConfig("{ this is not a sing-box document")
        }
    }

    companion object {
        private const val SOCKS_ONLY_CONFIG = """
            {
              "log": {"level": "warn"},
              "inbounds": [{
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": 1080
              }],
              "outbounds": [{"type": "direct", "tag": "direct"}],
              "route": {"final": "direct"}
            }
        """

        @BeforeClass
        @JvmStatic
        fun initializeLibbox() {
            // Mirror CustomerVpnService: native validation runs after libbox setup.
            val context = InstrumentationRegistry.getInstrumentation().targetContext
            Libbox.setup(SetupOptions().apply {
                basePath = context.filesDir.absolutePath
                workingPath = context.filesDir.absolutePath
                tempPath = context.cacheDir.absolutePath
            })
        }
    }
    @Test
    fun trojanConfigPassesNativeValidation() {
        val config = SubscriptionConverter.toSingBoxConfig(
            listOf(
                ServerLink(
                    ProtocolFamily.TROJAN,
                    "trojan://test-password@edge.example:443?security=tls&sni=edge.example&type=ws&path=%2Fvpn"
                )
            )
        )
        Libbox.checkConfig(config)
        assertTrue("Converted Trojan config must contain a TUN inbound", Libbox.hasTunInbound(config))
    }

    @Test
    fun vmessConfigPassesNativeValidation() {
        val payload = """
            {"v":"2","add":"edge.example","port":"443","id":"11111111-1111-4111-8111-111111111111",
             "aid":"0","scy":"auto","net":"ws","type":"none","host":"edge.example","path":"/vpn","tls":"tls","sni":"edge.example"}
        """.trimIndent()
        val link = "vmess://" + java.util.Base64.getEncoder()
            .encodeToString(payload.toByteArray(Charsets.UTF_8))
        val config = SubscriptionConverter.toSingBoxConfig(
            listOf(ServerLink(ProtocolFamily.VMESS, link))
        )
        Libbox.checkConfig(config)
        assertTrue("Converted VMess config must contain a TUN inbound", Libbox.hasTunInbound(config))
    }

    @Test
    fun shadowsocksConfigPassesNativeValidation() {
        val credentials = java.util.Base64.getUrlEncoder().withoutPadding()
            .encodeToString("aes-256-gcm:test-password".toByteArray(Charsets.UTF_8))
        val config = SubscriptionConverter.toSingBoxConfig(
            listOf(
                ServerLink(
                    ProtocolFamily.SHADOWSOCKS,
                    "ss://$credentials@edge.example:8388"
                )
            )
        )
        Libbox.checkConfig(config)
        assertTrue("Converted Shadowsocks config must contain a TUN inbound", Libbox.hasTunInbound(config))
    }

}
