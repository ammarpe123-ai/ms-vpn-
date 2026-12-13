package ir.customer.vpn

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.core.content.ContextCompat
import ir.customer.vpn.tunnel.CustomerVpnService
import ir.customer.vpn.ui.CustomerVpnApp
import ir.customer.vpn.ui.UserFacingError

class MainActivity : ComponentActivity() {
    private val model: MainViewModel by viewModels()
    private lateinit var vpnPermissionLauncher: ActivityResultLauncher<Intent>
    private lateinit var notificationPermissionLauncher: ActivityResultLauncher<String>
    private var statusCallback: ((String, String) -> Unit)? = null
    private var vpnStatusReceiverRegistered = false
    private val vpnStatusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val state = intent.getStringExtra(CustomerVpnService.EXTRA_STATUS_STATE).orEmpty()
            val message = intent.getStringExtra(CustomerVpnService.EXTRA_STATUS_MESSAGE).orEmpty()
            statusCallback?.invoke(state, message.ifBlank { state })
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ContextCompat.registerReceiver(
            this,
            vpnStatusReceiver,
            IntentFilter(CustomerVpnService.ACTION_STATUS),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        vpnStatusReceiverRegistered = true
        vpnPermissionLauncher = registerForActivityResult(
            ActivityResultContracts.StartActivityForResult()
        ) { result ->
            if (result.resultCode == RESULT_OK) {
                startPendingVpn()
            } else {
                model.clearPending()
                Toast.makeText(this, "مجوز VPN صادر نشد.", Toast.LENGTH_SHORT).show()
            }
        }
        notificationPermissionLauncher = registerForActivityResult(
            ActivityResultContracts.RequestPermission()
        ) {
            // A denied notification permission must not block the VPN. The
            // foreground service still runs; only its notification is hidden.
            launchVpnPermission()
        }

        setContent {
            CustomerVpnApp(
                model = model,
                onConfigReady = { config, apiBaseUrl, apiToken ->
                    model.rememberPending(config, apiBaseUrl, apiToken)
                    requestNotificationsThenConnect()
                },
                onDisconnect = { requestDisconnect() },
                onStatus = { callback -> statusCallback = callback }
            )
        }
    }

    override fun onStart() {
        super.onStart()
        model.reconcilePlatform(isVpnActive())
    }

    override fun onDestroy() {
        statusCallback = null
        if (vpnStatusReceiverRegistered) {
            runCatching { unregisterReceiver(vpnStatusReceiver) }
            vpnStatusReceiverRegistered = false
        }
        super.onDestroy()
    }

    private fun requestNotificationsThenConnect() {
        if (
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            launchVpnPermission()
        }
    }

    private fun launchVpnPermission() {
        if (model.currentPending() == null) return
        val permissionIntent = VpnService.prepare(this)
        if (permissionIntent == null) startPendingVpn()
        else vpnPermissionLauncher.launch(permissionIntent)
    }

    private fun startPendingVpn() {
        val pending = model.currentPending() ?: return
        val intent = Intent(this, CustomerVpnService::class.java).apply {
            action = CustomerVpnService.ACTION_CONNECT
            putExtra(CustomerVpnService.EXTRA_CONFIG_JSON, pending.config)
            pending.apiBaseUrl?.let { putExtra(CustomerVpnService.EXTRA_API_BASE_URL, it) }
            pending.apiToken?.let { putExtra(CustomerVpnService.EXTRA_API_TOKEN, it) }
        }
        try {
            ContextCompat.startForegroundService(this, intent)
            model.clearPending()
        } catch (error: RuntimeException) {
            // Keep the pending request so the user can retry after the failure.
            Toast.makeText(this, UserFacingError.forConnectStart(error), Toast.LENGTH_LONG).show()
        }
    }

    private fun requestDisconnect(): Boolean = try {
        startService(
            Intent(this, CustomerVpnService::class.java)
                .setAction(CustomerVpnService.ACTION_DISCONNECT)
        )
        true
    } catch (error: RuntimeException) {
        Toast.makeText(this, UserFacingError.forDisconnectStart(), Toast.LENGTH_LONG).show()
        false
    }

    private fun isVpnActive(): Boolean {
        val connectivity = getSystemService(ConnectivityManager::class.java) ?: return false
        return runCatching {
            connectivity.allNetworks.any { network ->
                connectivity.getNetworkCapabilities(network)
                    ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            }
        }.getOrDefault(false)
    }
}
