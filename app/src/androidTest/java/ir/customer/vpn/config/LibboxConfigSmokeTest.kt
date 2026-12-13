package ir.customer.vpn.config

import androidx.test.ext.junit.runners.AndroidJUnit4
import io.nekohasekai.libbox.Libbox
import org.junit.Assert.assertTrue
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
}
