package ir.customer.vpn.tunnel

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import android.os.ParcelFileDescriptor
import androidx.core.content.ContextCompat
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import ir.customer.vpn.config.ProtocolFamily
import ir.customer.vpn.config.ServerLink
import ir.customer.vpn.config.SubscriptionConverter
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Drives the real [CustomerVpnService] start-up gates on an emulator.
 *
 * Scope: Android VPN consent and local config validation only. No VPN server is
 * reachable and no tunnel is established, so nothing here proves that traffic reaches
 * a proxy. Real tunnel-traffic validation still needs an authorized configuration on a
 * device with network access.
 */
@RunWith(AndroidJUnit4::class)
class VpnServiceStartupTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private var statusReceiver: BroadcastReceiver? = null

    @Volatile
    private var terminalStatus: TerminalStatus? = null

    @Before
    fun grantVpnConsent() {
        setVpnAppOp("allow")
    }

    @After
    fun stopServiceAndRestoreConsent() {
        context.stopService(Intent(context, CustomerVpnService::class.java))
        setVpnAppOp("default")
        statusReceiver?.let { runCatching { context.unregisterReceiver(it) } }
        statusReceiver = null
        terminalStatus = null
    }

    @Test
    fun reportsMissingVpnConsentInsteadOfStartingTheCore() {
        setVpnAppOp("ignore")
        assumeTrue(
            "Platform did not apply the ACTIVATE_VPN app-op, so consent cannot be revoked here",
            VpnService.prepare(context) != null
        )
        val status = startAndAwaitTerminalStatus(tunReadyConfig())
        assertEquals(CustomerVpnService.STATE_FAILED, status.state)
        assertEquals(VpnFailureCode.PERMISSION_DENIED.state, status.code)
    }

    @Test
    fun rejectsMalformedJsonBeforeStartingTheCore() {
        assumeVpnConsentGranted()
        val status = startAndAwaitTerminalStatus("{ this is not a sing-box document")
        assertEquals(CustomerVpnService.STATE_FAILED, status.state)
        assertEquals(VpnFailureCode.INVALID_CONFIG.state, status.code)
    }

    @Test
    fun rejectsValidJsonWithoutTunInbound() {
        assumeVpnConsentGranted()
        val status = startAndAwaitTerminalStatus(SOCKS_ONLY_CONFIG)
        assertEquals(CustomerVpnService.STATE_FAILED, status.state)
        assertEquals(VpnFailureCode.INVALID_CONFIG.state, status.code)
    }

    @Test
    fun rejectsPlaintextVlessConfigBeforeStartingTheCore() {
        assumeVpnConsentGranted()
        val status = startAndAwaitTerminalStatus(PLAINTEXT_VLESS_CONFIG)
        assertEquals(CustomerVpnService.STATE_FAILED, status.state)
        assertEquals(VpnFailureCode.INVALID_CONFIG.state, status.code)
    }

    @Test
    fun rejectsEmptyConfigAfterEnteringTheForeground() {
        assumeVpnConsentGranted()
        val status = startAndAwaitTerminalStatus("")
        assertEquals(CustomerVpnService.STATE_FAILED, status.state)
        assertEquals(VpnFailureCode.INVALID_CONFIG.state, status.code)
    }

    @Test
    fun rejectsTunConfigWithoutSecureDnsBeforeStartingTheCore() {
        assumeVpnConsentGranted()
        val status = startAndAwaitTerminalStatus(INSECURE_DNS_TUN_CONFIG)
        assertEquals(CustomerVpnService.STATE_FAILED, status.state)
        assertEquals(VpnFailureCode.INVALID_CONFIG.state, status.code)
    }

    @Test
    fun rejectsTunConfigWithoutAutoRouteBeforeStartingTheCore() {
        assumeVpnConsentGranted()
        val status = startAndAwaitTerminalStatus(TUN_WITHOUT_AUTO_ROUTE_CONFIG)
        assertEquals(CustomerVpnService.STATE_FAILED, status.state)
        assertEquals(VpnFailureCode.INVALID_CONFIG.state, status.code)
    }

    private fun assumeVpnConsentGranted() {
        assumeTrue(
            "Platform did not apply the ACTIVATE_VPN app-op, so VPN consent cannot be granted here",
            VpnService.prepare(context) == null
        )
    }

    private fun startAndAwaitTerminalStatus(config: String): TerminalStatus {
        val latch = CountDownLatch(1)
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(receiverContext: Context, intent: Intent) {
                val state = intent.getStringExtra(CustomerVpnService.EXTRA_STATUS_STATE) ?: return
                // "connecting" is published before the gate under test runs.
                if (state == CustomerVpnService.STATE_CONNECTING) return
                terminalStatus = TerminalStatus(
                    state,
                    intent.getStringExtra(CustomerVpnService.EXTRA_STATUS_CODE).orEmpty(),
                    intent.getStringExtra(CustomerVpnService.EXTRA_STATUS_MESSAGE).orEmpty()
                )
                latch.countDown()
            }
        }
        statusReceiver = receiver
        ContextCompat.registerReceiver(
            context,
            receiver,
            IntentFilter(CustomerVpnService.ACTION_STATUS),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )

        val intent = Intent(context, CustomerVpnService::class.java)
            .setAction(CustomerVpnService.ACTION_CONNECT)
            .putExtra(CustomerVpnService.EXTRA_CONFIG_JSON, config)
        try {
            ContextCompat.startForegroundService(context, intent)
        } catch (error: IllegalStateException) {
            // Android 12+ refuses foreground-service starts from a background
            // instrumentation process. That is an environment limit, not a defect.
            assumeTrue("Platform blocked the foreground-service start: ${error.message}", false)
        }

        assertTrue(
            "No terminal status broadcast within ${STATUS_TIMEOUT_SECONDS}s",
            latch.await(STATUS_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        )
        return checkNotNull(terminalStatus)
    }

    private fun setVpnAppOp(mode: String) {
        val output = InstrumentationRegistry.getInstrumentation().uiAutomation
            .executeShellCommand("appops set ${context.packageName} ACTIVATE_VPN $mode")
            .use { ParcelFileDescriptor.AutoCloseInputStream(it).bufferedReader().readText() }
        assumeTrue(
            "appops set ACTIVATE_VPN $mode failed: ${output.trim()}",
            !output.contains("Error", ignoreCase = true) && !output.contains("Exception")
        )
    }

    private fun tunReadyConfig(): String = SubscriptionConverter.toSingBoxConfig(
        listOf(
            ServerLink(
                ProtocolFamily.VLESS,
                // TEST-NET-1 (RFC 5737) is never routed, so no server is contacted.
                "vless://11111111-1111-4111-8111-111111111111@192.0.2.1:443" +
                    "?security=tls&sni=edge.example&type=ws&path=%2Fvpn"
            )
        )
    )

    private data class TerminalStatus(val state: String, val code: String, val message: String)

    private companion object {
        const val STATUS_TIMEOUT_SECONDS = 60L
        const val SOCKS_ONLY_CONFIG = """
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

        // Valid sing-box JSON with a TUN inbound but a VLESS outbound without
        // TLS/Reality. Native validation accepts it; the security gate must not.
        const val PLAINTEXT_VLESS_CONFIG = """
            {
              "log": {"level": "warn"},
              "inbounds": [{
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "tun0",
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "mtu": 1500,
                "auto_route": true,
                "strict_route": true,
                "stack": "system"
              }],
              "outbounds": [{
                "type": "vless",
                "tag": "proxy",
                "server": "192.0.2.1",
                "server_port": 443,
                "uuid": "11111111-1111-4111-8111-111111111111"
              }],
              "route": {"final": "proxy"}
            }
        """

        // Encrypted payload, but the DNS module uses the platform resolver.
        const val INSECURE_DNS_TUN_CONFIG = """
            {
              "log": {"level": "warn"},
              "inbounds": [{
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "mtu": 1500,
                "auto_route": true,
                "strict_route": true,
                "stack": "system"
              }],
              "outbounds": [{
                "type": "vless",
                "tag": "proxy",
                "server": "192.0.2.1",
                "server_port": 443,
                "uuid": "11111111-1111-4111-8111-111111111111",
                "tls": {"enabled": true, "server_name": "edge.example"}
              }],
              "dns": {
                "servers": [{"type": "local", "tag": "dns"}],
                "final": "dns"
              },
              "route": {"final": "proxy"}
            }
        """

        // Secure DNS, but Android would not receive routes or VPN DNS.
        const val TUN_WITHOUT_AUTO_ROUTE_CONFIG = """
            {
              "log": {"level": "warn"},
              "inbounds": [{
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.0.1/30"],
                "auto_route": false,
                "strict_route": true,
                "stack": "system"
              }],
              "outbounds": [{
                "type": "vless",
                "tag": "proxy",
                "server": "192.0.2.1",
                "server_port": 443,
                "uuid": "11111111-1111-4111-8111-111111111111",
                "tls": {"enabled": true, "server_name": "edge.example"}
              }],
              "dns": {
                "servers": [{
                  "type": "https",
                  "tag": "dns",
                  "server": "1.1.1.1",
                  "detour": "proxy"
                }],
                "final": "dns"
              },
              "route": {"final": "proxy"}
            }
        """
    }
}
