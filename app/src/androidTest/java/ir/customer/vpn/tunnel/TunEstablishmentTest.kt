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
import java.net.NetworkInterface
import java.util.Collections
import java.util.concurrent.CopyOnWriteArrayList
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.fail
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Establishes a real Android TUN through [CustomerVpnService] with no VPN server.
 *
 * The proxy outbound points at TEST-NET-1 (RFC 5737), which is never routed, so this
 * test proves only that the generated config is accepted by the native core, that
 * libbox can create the Android TUN descriptor, and that the service removes the
 * interface on disconnect. It deliberately makes no claim that traffic reaches a proxy
 * or the internet; that still requires an authorized real configuration.
 */
@RunWith(AndroidJUnit4::class)
class TunEstablishmentTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private var statusReceiver: BroadcastReceiver? = null
    private val observedStates = CopyOnWriteArrayList<String>()
    private val observedMessages = java.util.concurrent.ConcurrentHashMap<String, String>()

    @After
    fun tearDown() {
        runCatching {
            context.startService(
                Intent(context, CustomerVpnService::class.java)
                    .setAction(CustomerVpnService.ACTION_DISCONNECT)
            )
        }
        awaitNoTunInterface()
        runCatching { context.stopService(Intent(context, CustomerVpnService::class.java)) }
        statusReceiver?.let { runCatching { context.unregisterReceiver(it) } }
        statusReceiver = null
        runCatching { setVpnAppOp("default") }
    }

    @Test
    fun establishesTunFromGeneratedConfigAndRemovesItOnDisconnect() {
        assumeTrue(
            "Platform did not apply the ACTIVATE_VPN app-op, so VPN consent cannot be granted here",
            run {
                setVpnAppOp("allow")
                VpnService.prepare(context) == null
            }
        )
        val config = SubscriptionConverter.toSingBoxConfig(
            listOf(
                ServerLink(
                    ProtocolFamily.VLESS,
                    "vless://11111111-1111-4111-8111-111111111111@192.0.2.1:443" +
                        "?security=tls&sni=edge.example&type=ws&path=%2Fvpn"
                )
            )
        )
        val expectedMtu = JSONObject(config).getJSONArray("inbounds").getJSONObject(0).getInt("mtu")

        registerStatusReceiver()
        ContextCompat.startForegroundService(
            context,
            Intent(context, CustomerVpnService::class.java)
                .setAction(CustomerVpnService.ACTION_CONNECT)
                .putExtra(CustomerVpnService.EXTRA_CONFIG_JSON, config)
        )

        awaitState(CustomerVpnService.STATE_TUNNEL_ESTABLISHED)
        observedStates.firstOrNull { it in FAILURE_STATES }?.let { failure ->
            fail("Service reported $failure: ${observedMessages[failure]}")
        }
        assertTrue(
            "Service never reported a TUN-established state, saw $observedStates",
            observedStates.contains(CustomerVpnService.STATE_TUNNEL_ESTABLISHED)
        )

        val tun = awaitTunInterface(TUN_ADDRESS)
        assertNotNull("Android did not create a TUN interface with $TUN_ADDRESS", tun)
        assertEquals("TUN MTU must match the generated config", expectedMtu, tun!!.mtu)
        assertTrue("TUN interface must be up", tun.isUp)

        context.startService(
            Intent(context, CustomerVpnService::class.java)
                .setAction(CustomerVpnService.ACTION_DISCONNECT)
        )
        awaitState(CustomerVpnService.STATE_DISCONNECTED)
        assertTrue(
            "Disconnect must publish a disconnected state, saw ${observedStates}",
            observedStates.contains(CustomerVpnService.STATE_DISCONNECTED)
        )
        assertNull("TUN interface survived disconnect", awaitNoTunInterface())
    }

    private fun registerStatusReceiver() {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(receiverContext: Context, intent: Intent) {
                val state = intent.getStringExtra(CustomerVpnService.EXTRA_STATUS_STATE) ?: return
                intent.getStringExtra(CustomerVpnService.EXTRA_STATUS_MESSAGE)
                    ?.let { observedMessages[state] = it }
                observedStates.add(state)
            }
        }
        statusReceiver = receiver
        ContextCompat.registerReceiver(
            context,
            receiver,
            IntentFilter(CustomerVpnService.ACTION_STATUS),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
    }

    private fun awaitState(expected: String) {
        val deadline = System.currentTimeMillis() + STATE_TIMEOUT_SECONDS * 1000
        while (System.currentTimeMillis() < deadline) {
            if (observedStates.contains(expected)) return
            Thread.sleep(POLL_INTERVAL_MS)
        }
    }

    private fun awaitTunInterface(address: String): NetworkInterface? {
        val deadline = System.currentTimeMillis() + INTERFACE_TIMEOUT_SECONDS * 1000
        while (System.currentTimeMillis() < deadline) {
            findTunInterface(address)?.let { return it }
            Thread.sleep(POLL_INTERVAL_MS)
        }
        return null
    }

    private fun awaitNoTunInterface(): NetworkInterface? {
        val deadline = System.currentTimeMillis() + INTERFACE_TIMEOUT_SECONDS * 1000
        while (System.currentTimeMillis() < deadline) {
            val tun = findTunInterface(TUN_ADDRESS)
            if (tun == null) return null
            Thread.sleep(POLL_INTERVAL_MS)
        }
        return findTunInterface(TUN_ADDRESS)
    }

    private fun findTunInterface(address: String): NetworkInterface? {
        val interfaces = NetworkInterface.getNetworkInterfaces() ?: return null
        return Collections.list(interfaces).firstOrNull { nif ->
            nif.interfaceAddresses.any { it.address?.hostAddress == address }
        }
    }

    private fun setVpnAppOp(mode: String) {
        InstrumentationRegistry.getInstrumentation().uiAutomation
            .executeShellCommand("appops set ${context.packageName} ACTIVATE_VPN $mode")
            .use { ParcelFileDescriptor.AutoCloseInputStream(it).bufferedReader().readText() }
    }

    private companion object {
        // Must match the TUN address that SubscriptionConverter generates.
        const val TUN_ADDRESS = "172.19.0.1"
        const val STATE_TIMEOUT_SECONDS = 120L
        const val INTERFACE_TIMEOUT_SECONDS = 20L
        const val POLL_INTERVAL_MS = 250L
        val FAILURE_STATES = setOf(CustomerVpnService.STATE_FAILED)
    }
}
