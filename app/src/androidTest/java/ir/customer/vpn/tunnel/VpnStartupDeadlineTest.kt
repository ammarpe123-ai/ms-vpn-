package ir.customer.vpn.tunnel

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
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
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Exercises the bounded-startup watchdog on a real service instance.
 *
 * No VPN server is contacted (the outbound is TEST-NET-1), so these tests prove only
 * that CONNECTING cannot outlive the configured deadline and that no TUN survives the
 * terminal state. They make no traffic or internet-access claim.
 */
@RunWith(AndroidJUnit4::class)
class VpnStartupDeadlineTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private var statusReceiver: BroadcastReceiver? = null
    private val observedStates = CopyOnWriteArrayList<String>()
    private val observedCodes = java.util.concurrent.ConcurrentHashMap<String, String>()

    @Before
    fun grantVpnConsent() {
        setVpnAppOp("allow")
    }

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
    fun startupDeadlinePublishesStartupTimeoutAndLeavesNoTun() {
        assumeVpnConsentGranted()
        assumeNetworkAvailable()
        assumePreviousCoreIsClean()
        registerStatusReceiver()

        startConnect(
            Intent(context, CustomerVpnService::class.java)
                .setAction(CustomerVpnService.ACTION_CONNECT)
                .putExtra(CustomerVpnService.EXTRA_CONFIG_JSON, tunReadyConfig())
                .putExtra(CustomerVpnService.EXTRA_STARTUP_TIMEOUT_MS, 1L)
        )

        awaitAnyState(CustomerVpnService.STATE_FAILED)
        assertTrue(
            "Startup deadline must publish a failed state, saw $observedStates",
            observedStates.contains(CustomerVpnService.STATE_FAILED)
        )
        assertEquals(
            "Startup deadline must use the dedicated failure code",
            VpnFailureCode.STARTUP_TIMEOUT.state,
            observedCodes[CustomerVpnService.STATE_FAILED]
        )
        assertNull("TUN interface survived a startup timeout", awaitNoTunInterface())
        assertTrue(
            "The process-wide core gate must be released after a timed-out startup",
            awaitCoreGateReleased()
        )
        assertTrue(
            "A timed-out startup must not remain CONNECTING",
            awaitStatusLeftConnecting()
        )
    }

    @Test
    fun disconnectRequestedImmediatelyAfterConnectLeavesNoTun() {
        assumeVpnConsentGranted()
        assumePreviousCoreIsClean()
        registerStatusReceiver()

        startConnect(
            Intent(context, CustomerVpnService::class.java)
                .setAction(CustomerVpnService.ACTION_CONNECT)
                .putExtra(CustomerVpnService.EXTRA_CONFIG_JSON, tunReadyConfig())
                .putExtra(CustomerVpnService.EXTRA_STARTUP_TIMEOUT_MS, 60_000L)
        )
        startDisconnect()

        awaitAnyState(CustomerVpnService.STATE_DISCONNECTED, CustomerVpnService.STATE_FAILED)
        assertTrue(
            "Disconnect during startup must reach a terminal state, saw $observedStates",
            observedStates.contains(CustomerVpnService.STATE_DISCONNECTED) ||
                observedStates.contains(CustomerVpnService.STATE_FAILED)
        )
        assertNull("TUN interface survived disconnect during startup", awaitNoTunInterface())
        assertTrue(
            "The process-wide core gate must be released after disconnect during startup",
            awaitCoreGateReleased()
        )
        assertTrue(
            "Disconnect during startup must not remain CONNECTING",
            awaitStatusLeftConnecting()
        )
    }

    private fun assumeVpnConsentGranted() {
        assumeTrue(
            "Platform did not apply the ACTIVATE_VPN app-op, so VPN consent cannot be granted here",
            VpnService.prepare(context) == null
        )
    }

    private fun assumeNetworkAvailable() {
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        val network = connectivity.activeNetwork
        val capabilities = network?.let { connectivity.getNetworkCapabilities(it) }
        assumeTrue(
            "No network with INTERNET capability; startup would fail before the deadline",
            capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
        )
    }

    private fun assumePreviousCoreIsClean() {
        assumeTrue(
            "A previous test left the native core gate held; skipping to avoid cross-test interference",
            awaitCoreGateReleased()
        )
    }

    private fun registerStatusReceiver() {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(receiverContext: Context, intent: Intent) {
                val state = intent.getStringExtra(CustomerVpnService.EXTRA_STATUS_STATE) ?: return
                observedCodes[state] = intent.getStringExtra(CustomerVpnService.EXTRA_STATUS_CODE).orEmpty()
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

    private fun startConnect(intent: Intent) {
        try {
            ContextCompat.startForegroundService(context, intent)
        } catch (error: IllegalStateException) {
            // Android 12+ refuses foreground-service starts from a background
            // instrumentation process. That is an environment limit, not a defect.
            assumeTrue("Platform blocked the foreground-service start: ${error.message}", false)
        }
    }

    private fun startDisconnect() {
        try {
            ContextCompat.startForegroundService(
                context,
                Intent(context, CustomerVpnService::class.java)
                    .setAction(CustomerVpnService.ACTION_DISCONNECT)
            )
        } catch (error: IllegalStateException) {
            assumeTrue("Platform blocked the disconnect start: ${error.message}", false)
        }
    }

    private fun awaitAnyState(vararg expected: String) {
        val deadline = System.currentTimeMillis() + STATE_TIMEOUT_SECONDS * 1000
        while (System.currentTimeMillis() < deadline) {
            if (observedStates.any { it in expected }) return
            Thread.sleep(POLL_INTERVAL_MS)
        }
    }

    private fun awaitCoreGateReleased(): Boolean {
        val deadline = System.currentTimeMillis() + GATE_TIMEOUT_SECONDS * 1000
        while (System.currentTimeMillis() < deadline) {
            if (!CoreGate.processWide.isHeld()) return true
            Thread.sleep(POLL_INTERVAL_MS)
        }
        return !CoreGate.processWide.isHeld()
    }

    private fun awaitStatusLeftConnecting(): Boolean {
        val deadline = System.currentTimeMillis() + GATE_TIMEOUT_SECONDS * 1000
        while (System.currentTimeMillis() < deadline) {
            val state = VpnStatusStore.latest?.state
            if (state != VpnConnectionState.CONNECTING) return true
            Thread.sleep(POLL_INTERVAL_MS)
        }
        return VpnStatusStore.latest?.state != VpnConnectionState.CONNECTING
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
                "vless://11111111-1111-4111-8111-111111111111@192.0.2.1:443" +
                    "?security=tls&sni=edge.example&type=ws&path=%2Fvpn"
            )
        )
    )

    private companion object {
        // Must match the TUN address that SubscriptionConverter generates.
        const val TUN_ADDRESS = "172.19.0.1"
        const val STATE_TIMEOUT_SECONDS = 60L
        const val GATE_TIMEOUT_SECONDS = 20L
        const val INTERFACE_TIMEOUT_SECONDS = 20L
        const val POLL_INTERVAL_MS = 250L
    }
}
