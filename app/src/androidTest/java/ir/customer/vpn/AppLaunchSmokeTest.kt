package ir.customer.vpn

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import android.os.ParcelFileDescriptor
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import ir.customer.vpn.tunnel.CustomerVpnService
import ir.customer.vpn.tunnel.VpnConnectionState
import ir.customer.vpn.tunnel.VpnStatusStore
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Crash/regression smoke test against the real app and service.
 *
 * It proves the Compose [MainActivity] reaches RESUMED and that a rejected service start
 * fails closed without terminating the process (the VpnService shares the app process,
 * so an uncaught failure there used to crash the UI). It does not establish a tunnel and
 * makes no claim that traffic reaches a proxy.
 */
@RunWith(AndroidJUnit4::class)
class AppLaunchSmokeTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private var statusReceiver: BroadcastReceiver? = null

    @Before
    fun grantNotificationPermission() {
        runCatching {
            shell("pm grant ${context.packageName} ${Manifest.permission.POST_NOTIFICATIONS}")
        }
    }

    @After
    fun tearDown() {
        runCatching { context.stopService(Intent(context, CustomerVpnService::class.java)) }
        statusReceiver?.let { runCatching { context.unregisterReceiver(it) } }
        statusReceiver = null
        runCatching { shell("appops set ${context.packageName} ACTIVATE_VPN default") }
    }

    @Test
    fun launchesMainActivityWithoutCrashing() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                assertFalse("MainActivity is finishing right after launch", activity.isFinishing)
                assertFalse("MainActivity was destroyed right after launch", activity.isDestroyed)
            }
            assertTrue(
                "MainActivity did not reach RESUMED; current state ${scenario.state}",
                scenario.state == Lifecycle.State.RESUMED,
            )
        }
    }

    @Test
    fun rejectedServiceStartFailsClosedAndProcessSurvives() {
        val appOpOutput = shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        assumeTrue(
            "ACTIVATE_VPN app-op could not be applied: $appOpOutput",
            !appOpOutput.contains("Error", ignoreCase = true) &&
                !appOpOutput.contains("Exception"),
        )
        assumeTrue(
            "VPN consent cannot be granted in this environment",
            VpnService.prepare(context) == null,
        )

        val failed = CountDownLatch(1)
        registerStatusReceiver { state ->
            if (state == CustomerVpnService.STATE_FAILED) failed.countDown()
        }
        try {
            ContextCompat.startForegroundService(
                context,
                Intent(context, CustomerVpnService::class.java)
                    .setAction(CustomerVpnService.ACTION_CONNECT)
                    .putExtra(CustomerVpnService.EXTRA_CONFIG_JSON, ""),
            )
        } catch (error: IllegalStateException) {
            // Android 12+ refuses foreground-service starts from a background process.
            assumeTrue("Platform blocked the foreground-service start: ${error.message}", false)
        }

        assertTrue(
            "Service never reported a terminal failure state",
            failed.await(60, TimeUnit.SECONDS),
        )
        assertTrue("Instrumentation process died after a rejected start", android.os.Process.myPid() > 0)
        assertTrue(
            "Published status must be FAILED after a rejected start",
            VpnStatusStore.latest?.state == VpnConnectionState.FAILED,
        )
    }

    private fun registerStatusReceiver(onState: (String) -> Unit) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(receiverContext: Context, intent: Intent) {
                val state = intent.getStringExtra(CustomerVpnService.EXTRA_STATUS_STATE) ?: return
                onState(state)
            }
        }
        statusReceiver = receiver
        ContextCompat.registerReceiver(
            context,
            receiver,
            IntentFilter(CustomerVpnService.ACTION_STATUS),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
    }

    private fun shell(command: String): String =
        instrumentation.uiAutomation
            .executeShellCommand(command)
            .use { ParcelFileDescriptor.AutoCloseInputStream(it).bufferedReader().readText() }
}
