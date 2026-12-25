package ir.customer.vpn

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CardMembership
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.lifecycle.ViewModelProvider
import ir.customer.vpn.api.AccountStatus
import ir.customer.vpn.api.VpnServer
import ir.customer.vpn.tunnel.CustomerVpnService
import ir.customer.vpn.tunnel.VpnConnectionState
import ir.customer.vpn.tunnel.VpnStatus
import ir.customer.vpn.tunnel.VpnStatusStore
import ir.customer.vpn.ui.VpnViewModel
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

private val Night = Color(0xFF070D18)
private val Panel = Color(0xFF111B2E)
private val PanelAlt = Color(0xFF0B1424)
private val Accent = Color(0xFF57D6B2)
private val Muted = Color(0xFF9BAAC2)
private val Danger = Color(0xFFFF6B6B)
private val Warning = Color(0xFFFFC857)

private enum class AppDestination(val label: String) {
    HOME("خانه"),
    SERVERS("سرورها"),
    SUBSCRIPTION("اشتراک"),
    ACCOUNT("حساب"),
}

class MainActivity : ComponentActivity() {
    private lateinit var viewModel: VpnViewModel
    private lateinit var vpnPermissionLauncher: ActivityResultLauncher<Intent>
    private lateinit var notificationPermissionLauncher: ActivityResultLauncher<String>
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private val physicalNetworks = mutableSetOf<Network>()

    private val vpnStatusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            viewModel.onServiceStatus(
                intent.getStringExtra(CustomerVpnService.EXTRA_STATUS_STATE).orEmpty(),
                intent.getStringExtra(CustomerVpnService.EXTRA_STATUS_CODE).orEmpty(),
                intent.getStringExtra(CustomerVpnService.EXTRA_STATUS_MESSAGE).orEmpty(),
            )
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        viewModel = ViewModelProvider(this)[VpnViewModel::class.java]
        ContextCompat.registerReceiver(
            this,
            vpnStatusReceiver,
            IntentFilter(CustomerVpnService.ACTION_STATUS),
            CustomerVpnService.STATUS_PERMISSION,
            null,
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        notificationPermissionLauncher = registerForActivityResult(
            ActivityResultContracts.RequestPermission()
        ) { }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            // Without this the foreground VPN notification is hidden on Android 13+.
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        vpnPermissionLauncher = registerForActivityResult(
            ActivityResultContracts.StartActivityForResult()
        ) { result ->
            if (result.resultCode == RESULT_OK) {
                startPendingVpn()
            } else {
                viewModel.clearPendingConnection()
                Toast.makeText(this, "مجوز VPN صادر نشد.", Toast.LENGTH_SHORT).show()
            }
        }
        registerPhysicalNetworkCallback()

        setContent {
            MsvpnApp(
                viewModel = viewModel,
                onConfigReady = { config, apiBaseUrl, apiToken, serverId ->
                    viewModel.stageConnection(config, apiBaseUrl, apiToken, serverId)
                    val permissionIntent = VpnService.prepare(this)
                    if (permissionIntent == null) startPendingVpn()
                    else vpnPermissionLauncher.launch(permissionIntent)
                },
                onDisconnect = {
                    viewModel.beginDisconnect()
                    startService(
                        Intent(this, CustomerVpnService::class.java)
                            .setAction(CustomerVpnService.ACTION_DISCONNECT)
                    )
                },
            )
        }
    }

    override fun onDestroy() {
        networkCallback?.let { callback ->
            runCatching {
                getSystemService(ConnectivityManager::class.java)
                    ?.unregisterNetworkCallback(callback)
            }
        }
        networkCallback = null
        runCatching { unregisterReceiver(vpnStatusReceiver) }
        super.onDestroy()
    }

    private fun isPhysicalNetwork(
        network: Network,
        capabilities: NetworkCapabilities? = null,
    ): Boolean {
        val resolved = capabilities
            ?: getSystemService(ConnectivityManager::class.java)
                ?.getNetworkCapabilities(network)
            ?: return false
        return resolved.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            resolved.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED) &&
            !resolved.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
    }

    private fun updateNetworkState() {
        if (isDestroyed) return
        val available = synchronized(physicalNetworks) { physicalNetworks.isNotEmpty() }
        runOnUiThread { viewModel.onNetworkChanged(available) }
    }

    @Suppress("DEPRECATION")
    private fun registerPhysicalNetworkCallback() {
        val connectivity = getSystemService(ConnectivityManager::class.java) ?: return
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (!isPhysicalNetwork(network)) return
                synchronized(physicalNetworks) { physicalNetworks.add(network) }
                updateNetworkState()
            }

            override fun onLost(network: Network) {
                synchronized(physicalNetworks) { physicalNetworks.remove(network) }
                updateNetworkState()
            }

            override fun onUnavailable() {
                synchronized(physicalNetworks) { physicalNetworks.clear() }
                updateNetworkState()
            }

            override fun onCapabilitiesChanged(
                network: Network,
                capabilities: NetworkCapabilities,
            ) {
                synchronized(physicalNetworks) {
                    if (isPhysicalNetwork(network, capabilities)) {
                        physicalNetworks.add(network)
                    } else {
                        physicalNetworks.remove(network)
                    }
                }
                updateNetworkState()
            }
        }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
            .build()
        networkCallback = callback
        try {
            connectivity.registerNetworkCallback(request, callback)
            synchronized(physicalNetworks) {
                physicalNetworks.clear()
                connectivity.allNetworks
                    .filter { isPhysicalNetwork(it) }
                    .forEach { physicalNetworks.add(it) }
            }
            updateNetworkState()
        } catch (error: Exception) {
            // Connectivity callbacks are advisory. Never crash or show a false
            // outage banner just because an OEM rejected registration.
            networkCallback = null
            Log.w("MSVPN", "Physical network monitor unavailable", error)
        }
    }

    private fun startPendingVpn() {
        val pending = viewModel.takePendingConnection() ?: return
        val intent = Intent(this, CustomerVpnService::class.java).apply {
            action = CustomerVpnService.ACTION_CONNECT
            putExtra(CustomerVpnService.EXTRA_CONFIG_JSON, pending.config)
            pending.apiBaseUrl?.let { putExtra(CustomerVpnService.EXTRA_API_BASE_URL, it) }
            pending.apiToken?.let { putExtra(CustomerVpnService.EXTRA_API_TOKEN, it) }
            pending.serverId?.let { putExtra(CustomerVpnService.EXTRA_SERVER_ID, it) }
        }
        try {
            ContextCompat.startForegroundService(this, intent)
        } catch (error: Exception) {
            Toast.makeText(
                this,
                "سیستم اجازه شروع سرویس VPN را نداد؛ برنامه را باز نگه دار و دوباره تلاش کن.",
                Toast.LENGTH_LONG
            ).show()
        }
    }
}

@Composable
private fun MsvpnApp(
    viewModel: VpnViewModel,
    onConfigReady: (String, String?, String?, Int?) -> Unit,
    onDisconnect: () -> Unit,
) {
    var destination by rememberSaveable { mutableStateOf(AppDestination.HOME) }
    var showLicenses by remember { mutableStateOf(false) }
    val context = LocalContext.current
    val notices = remember {
        runCatching {
            val thirdParty = context.assets.open("THIRD_PARTY_NOTICES.md")
                .bufferedReader().use { it.readText() }
            val gpl = context.assets.open("LICENSES/GPL-3.0.txt")
                .bufferedReader().use { it.readText() }
            "$thirdParty\n\n---\n\nمتن کامل مجوز GPL-3.0\n\n$gpl"
        }.getOrElse { "اطلاعیه یا متن کامل مجوز متن‌باز در این نسخه در دسترس نیست." }
    }

    LaunchedEffect(Unit) {
        VpnStatusStore.latest?.let { latest ->
            viewModel.onServiceStatus(wireStateOf(latest), latest.code, latest.message)
        }
    }

    val connectServer: (VpnServer) -> Unit = { server ->
        viewModel.connectServer(server) { config, baseUrl, token, serverId ->
            onConfigReady(config, baseUrl, token, serverId)
        }
    }

    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
        MaterialTheme(
            colorScheme = darkColorScheme(
                background = Night,
                surface = Panel,
                primary = Accent,
                onPrimary = Night,
                onBackground = Color.White,
                onSurface = Color.White,
                surfaceVariant = PanelAlt,
                onSurfaceVariant = Muted,
            )
        ) {
            Scaffold(
                containerColor = Night,
                bottomBar = {
                    NavigationBar(containerColor = Panel) {
                        NavigationDestination.entries.forEach { item ->
                            NavigationBarItem(
                                selected = destination == item.destination,
                                onClick = { destination = item.destination },
                                icon = { Icon(item.icon, contentDescription = null) },
                                label = { Text(item.destination.label, fontSize = 11.sp) },
                            )
                        }
                    }
                },
            ) { padding ->
                Box(Modifier.fillMaxSize().padding(padding)) {
                    when (destination) {
                        AppDestination.HOME -> HomeScreen(
                            viewModel = viewModel,
                            onOpenServers = { destination = AppDestination.SERVERS },
                            onOpenAccount = { destination = AppDestination.ACCOUNT },
                            onConnectServer = connectServer,
                            onDisconnect = onDisconnect,
                        )
                        AppDestination.SERVERS -> ServersScreen(
                            viewModel = viewModel,
                            onOpenAccount = { destination = AppDestination.ACCOUNT },
                            onConnectServer = connectServer,
                        )
                        AppDestination.SUBSCRIPTION -> SubscriptionScreen(
                            viewModel = viewModel,
                            onOpenAccount = { destination = AppDestination.ACCOUNT },
                        )
                        AppDestination.ACCOUNT -> AccountScreen(
                            viewModel = viewModel,
                            onOpenServers = { destination = AppDestination.SERVERS },
                            onConfigReady = onConfigReady,
                            onShowLicenses = { showLicenses = true },
                        )
                    }
                }
            }
            if (showLicenses) {
                AlertDialog(
                    onDismissRequest = { showLicenses = false },
                    title = { Text("مجوزها و اطلاعیه‌های متن‌باز") },
                    text = {
                        Text(
                            notices,
                            modifier = Modifier.heightIn(max = 420.dp).verticalScroll(rememberScrollState()),
                            color = Muted,
                        )
                    },
                    confirmButton = {
                        TextButton(onClick = { showLicenses = false }) { Text("بستن") }
                    },
                )
            }
        }
    }
}

private enum class NavigationDestination(
    val destination: AppDestination,
    val icon: ImageVector,
) {
    HOME(AppDestination.HOME, Icons.Default.Home),
    SERVERS(AppDestination.SERVERS, Icons.Default.Dns),
    SUBSCRIPTION(AppDestination.SUBSCRIPTION, Icons.Default.CardMembership),
    ACCOUNT(AppDestination.ACCOUNT, Icons.Default.Person),
}

@Composable
private fun ScreenContainer(
    verticalArrangement: Arrangement.Vertical = Arrangement.spacedBy(14.dp),
    content: @Composable ColumnScope.() -> Unit,
) {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        Column(
            modifier = Modifier
                .widthIn(max = 760.dp)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(20.dp),
            verticalArrangement = verticalArrangement,
            content = content,
        )
    }
}

@Composable
private fun HomeScreen(
    viewModel: VpnViewModel,
    onOpenServers: () -> Unit,
    onOpenAccount: () -> Unit,
    onConnectServer: (VpnServer) -> Unit,
    onDisconnect: () -> Unit,
) {
    ScreenContainer {
        BrandHeader("خانه", "اتصال امن و شفاف")
        ConnectionCard(
            viewModel = viewModel,
            onOpenServers = onOpenServers,
            onOpenAccount = onOpenAccount,
            onConnectServer = onConnectServer,
            onDisconnect = onDisconnect,
        )
        SelectedServerCard(viewModel, onOpenServers)
        InfoCard(
            title = "شفافیت وضعیت",
            body = "این برنامه فقط زمانی «تونل برقرار» را نشان می‌دهد که هسته sing-box اجرا شده و Android یک رابط TUN واقعی ساخته باشد. " +
                "این وضعیت به‌تنهایی ثابت نمی‌کند که بسته‌ها از پروکسی بیرون رفته‌اند؛ بنابراین «ترافیک تأییدشده» بدون آزمون داده‌ای نمایش داده نمی‌شود.",
        )
        InfoCard(
            title = "محدودیت‌های امنیتی",
            body = "Kill switch و split tunneling در این نسخه پیاده‌سازی نشده‌اند. آمار ترافیک، پینگ و سرعت هم چون منبع قابل‌اعتماد متصل نیست، نمایش داده نمی‌شوند.",
        )
    }
}

@Composable
private fun ConnectionCard(
    viewModel: VpnViewModel,
    onOpenServers: () -> Unit,
    onOpenAccount: () -> Unit,
    onConnectServer: (VpnServer) -> Unit,
    onDisconnect: () -> Unit,
) {
    val status = viewModel.connectionStatus
    val active = viewModel.tunnelActive
    val statusColor = when (status.state) {
        VpnConnectionState.TUNNEL_ESTABLISHED, VpnConnectionState.TRAFFIC_VERIFIED -> Accent
        VpnConnectionState.CONNECTING -> Warning
        VpnConnectionState.FAILED -> Danger
        VpnConnectionState.DISCONNECTED -> Muted
    }
    val actionLabel = when {
        viewModel.disconnecting -> "در حال قطع اتصال..."
        active -> "قطع اتصال VPN"
        !viewModel.hasCredentials -> "تنظیم حساب"
        viewModel.selectedServer == null -> "انتخاب سرور"
        viewModel.busy -> "در حال دریافت پیکربندی..."
        else -> "اتصال"
    }
    val actionEnabled = !viewModel.busy && !viewModel.disconnecting
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(28.dp),
        colors = CardDefaults.cardColors(containerColor = Panel),
        border = BorderStroke(1.dp, statusColor.copy(alpha = 0.35f)),
    ) {
        Column(Modifier.fillMaxWidth().padding(22.dp)) {
            Text("وضعیت اتصال", color = Muted, fontSize = 12.sp)
            Spacer(Modifier.height(6.dp))
            Text(status.state.displayLabel, color = statusColor, fontSize = 25.sp, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(8.dp))
            Text(
                viewModel.message.ifBlank { defaultStatusMessage(status.state) },
                color = Muted,
                fontSize = 13.sp,
            )
            if (!viewModel.networkAvailable) {
                Spacer(Modifier.height(8.dp))
                Text(
                    "شبکه فیزیکی در دسترس نیست. تا بازگشت شبکه، اتصال ممکن است موقتاً کار نکند.",
                    color = Danger,
                    fontSize = 12.sp,
                )
            }
            if (status.state == VpnConnectionState.TUNNEL_ESTABLISHED) {
                Spacer(Modifier.height(8.dp))
                if (status.apiReachable) {
                    Text(
                        "API قابل دسترسی است، اما عبور ترافیک از پروکسی تأیید نشده است.",
                        color = Accent,
                        fontSize = 12.sp,
                    )
                } else {
                    Text(
                        "تونل برقرار است، اما عبور واقعی ترافیک هنوز تأیید نشده است.",
                        color = Warning,
                        fontSize = 12.sp,
                    )
                }
            }
            if (status.state == VpnConnectionState.TRAFFIC_VERIFIED) {
                Spacer(Modifier.height(8.dp))
                Text("عبور ترافیک با آزمون داده‌ای تأیید شد.", color = Accent, fontSize = 12.sp)
            }
            if (status.state == VpnConnectionState.FAILED && status.code.isNotBlank()) {
                Spacer(Modifier.height(8.dp))
                Text("کد خطا: ${status.code}", color = Danger, fontSize = 11.sp)
            }
            Spacer(Modifier.height(16.dp))
            Button(
                onClick = {
                    when {
                        viewModel.disconnecting -> Unit
                        active -> onDisconnect()
                        !viewModel.hasCredentials -> onOpenAccount()
                        viewModel.selectedServer == null -> onOpenServers()
                        else -> viewModel.selectedServer?.let(onConnectServer)
                    }
                },
                enabled = actionEnabled,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(actionLabel)
            }
            if (!viewModel.hasCredentials) {
                Spacer(Modifier.height(6.dp))
                Text(
                    "توکن و آدرس API فقط در حافظه برنامه نگهداری می‌شوند.",
                    color = Muted,
                    fontSize = 11.sp,
                )
            }
        }
    }
}

@Composable
private fun SelectedServerCard(viewModel: VpnViewModel, onOpenServers: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = PanelAlt),
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Text("سرور انتخاب‌شده", color = Muted, fontSize = 12.sp)
            Spacer(Modifier.height(6.dp))
            val server = viewModel.selectedServer
            if (server == null) {
                Text("هنوز سروری انتخاب نشده است.", color = Color.White, fontSize = 14.sp)
                Spacer(Modifier.height(8.dp))
                OutlinedButton(onClick = onOpenServers) { Text("انتخاب سرور") }
            } else {
                Text(server.name, color = Color.White, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                Text(
                    "${server.protocol.uppercase()} · ${server.region} · ${if (server.isFree) "رایگان" else "پولی"}",
                    color = Muted,
                    fontSize = 12.sp,
                )
                Spacer(Modifier.height(8.dp))
                OutlinedButton(onClick = onOpenServers, enabled = !viewModel.tunnelActive) {
                    Text("تغییر سرور")
                }
            }
        }
    }
}

@Composable
private fun ServersScreen(
    viewModel: VpnViewModel,
    onOpenAccount: () -> Unit,
    onConnectServer: (VpnServer) -> Unit,
) {
    ScreenContainer(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        BrandHeader("سرورها", "فهرست سرورهای منتشرشده از پنل")
        if (!viewModel.hasCredentials) {
            SetupPrompt(onOpenAccount)
            return@ScreenContainer
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            OutlinedButton(onClick = { viewModel.refreshServers() }, enabled = !viewModel.busy) {
                Text("بروزرسانی فهرست")
            }
            if (viewModel.busy) CircularProgressIndicator(modifier = Modifier.size(22.dp), strokeWidth = 2.dp)
        }
        if (viewModel.servers.isEmpty()) {
            InfoCard("سروری در دسترس نیست", "اگر فهرست خالی است، اتصال API و انتشار سرورها را در پنل بررسی کن.")
        }
        viewModel.servers.forEach { server ->
            ServerCard(
                server = server,
                selected = viewModel.selectedServer?.id == server.id,
                connectEnabled = !viewModel.busy && !viewModel.tunnelActive,
                onSelect = { viewModel.selectServer(server) },
                onConnect = { onConnectServer(server) },
            )
        }
    }
}

@Composable
private fun ServerCard(
    server: VpnServer,
    selected: Boolean,
    connectEnabled: Boolean,
    onSelect: () -> Unit,
    onConnect: () -> Unit,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = if (selected) Panel else PanelAlt),
        border = if (selected) BorderStroke(1.dp, Accent) else null,
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(server.name, color = Color.White, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                Badge(if (server.isFree) "رایگان" else "پولی", if (server.isFree) Accent else Warning)
            }
            Spacer(Modifier.height(4.dp))
            Text("${server.protocol.uppercase()} · ${server.region}", color = Muted, fontSize = 12.sp)
            if (selected) {
                Spacer(Modifier.height(6.dp))
                Text("انتخاب‌شده", color = Accent, fontSize = 11.sp)
            }
            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = onSelect, enabled = connectEnabled) { Text("انتخاب") }
                Button(onClick = onConnect, enabled = connectEnabled) { Text("اتصال") }
            }
        }
    }
}

@Composable
private fun SubscriptionScreen(viewModel: VpnViewModel, onOpenAccount: () -> Unit) {
    ScreenContainer(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        BrandHeader("اشتراک", "وضعیت حساب از سرور خوانده می‌شود")
        if (!viewModel.hasCredentials) {
            SetupPrompt(onOpenAccount)
            return@ScreenContainer
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            OutlinedButton(onClick = { viewModel.refreshAccountStatus() }, enabled = !viewModel.accountBusy) {
                Text("بروزرسانی وضعیت")
            }
            if (viewModel.accountBusy) CircularProgressIndicator(modifier = Modifier.size(22.dp), strokeWidth = 2.dp)
        }
        val status = viewModel.accountStatus
        if (status == null) {
            InfoCard("وضعیت دریافت نشده", "برای خواندن وضعیت اشتراک و زمان رایگان، دکمه بروزرسانی را بزن.")
        } else {
            SubscriptionDetails(status)
        }
        InfoCard(
            title = "محدوده این نسخه",
            body = "خرید و تمدید خودکار پرداخت در این نسخه وجود ندارد. اشتراک پولی توسط مدیر در پنل ثبت می‌شود و انقضا و سهمیه رایگان در سرور اعمال می‌گردد.",
        )
    }
}

@Composable
private fun SubscriptionDetails(status: AccountStatus) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = Panel),
    ) {
        Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            StatusLine(
                "وضعیت اشتراک",
                if (status.subscriptionActive) "فعال" else "غیرفعال",
                if (status.subscriptionActive) Accent else Warning,
            )
            StatusLine(
                "پایان اشتراک",
                when {
                    !status.subscriptionActive -> "—"
                    status.subscriptionExpiresAt == null -> "بدون تاریخ انقضا (ثبت دستی مدیر)"
                    else -> formatDateTime(status.subscriptionExpiresAt)
                },
            )
            StatusLine("زمان رایگان باقی‌مانده", formatDuration(status.freeSecondsRemaining))
            StatusLine("سقف زمان رایگان", formatDuration(status.freeLimitSeconds))
            StatusLine("نشست فعال", if (status.activeSession) "بله" else "خیر")
            StatusLine("زمان باقی‌مانده نشست", formatDuration(status.remainingSeconds))
            StatusLine("زمان سرور", formatDateTime(status.serverTime))
            Spacer(Modifier.height(4.dp))
            Text(
                "این مقادیر در آخرین درخواست از سرور خوانده شده‌اند؛ ساعت دستگاه ملاک محاسبه سهمیه نیست.",
                color = Muted,
                fontSize = 11.sp,
            )
        }
    }
}

@Composable
private fun AccountScreen(
    viewModel: VpnViewModel,
    onOpenServers: () -> Unit,
    onConfigReady: (String, String?, String?, Int?) -> Unit,
    onShowLicenses: () -> Unit,
) {
    var baseUrl by remember(viewModel.apiBaseUrl) { mutableStateOf(viewModel.apiBaseUrl) }
    var token by remember(viewModel.apiToken) { mutableStateOf(viewModel.apiToken) }
    var showAdvanced by remember { mutableStateOf(false) }
    val clipboard = LocalClipboardManager.current

    ScreenContainer(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        BrandHeader("حساب", "تنظیم اتصال و اطلاعات محصول")

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = Panel),
        ) {
            Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("حساب API", color = Accent, fontWeight = FontWeight.Bold)
                OutlinedTextField(
                    value = baseUrl,
                    onValueChange = { baseUrl = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("آدرس HTTPS سرور API") },
                    singleLine = true,
                )
                OutlinedTextField(
                    value = token,
                    onValueChange = { token = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("توکن دسترسی حساب") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                )
                Button(
                    onClick = {
                        if (viewModel.applyCredentials(baseUrl, token)) {
                            viewModel.refreshAll()
                            onOpenServers()
                        }
                    },
                    enabled = !viewModel.busy && !viewModel.accountBusy,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("اعمال و دریافت اطلاعات")
                }
                Text(
                    "توکن و آدرس API فقط در حافظه برنامه نگهداری می‌شوند و روی دستگاه ذخیره نمی‌شوند. پس از بستن کامل برنامه باید دوباره وارد شوند.",
                    color = Muted,
                    fontSize = 11.sp,
                )
            }
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = PanelAlt),
        ) {
            Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("درباره MS VPN", color = Accent, fontWeight = FontWeight.Bold)
                Text("Team Masir", color = Color.White, fontWeight = FontWeight.Bold)
                Text("Software Development Team", color = Muted, fontSize = 12.sp)
                Text("Managed by Ammar Shahnawazi", color = Muted, fontSize = 12.sp)
                Text("Developer: Ammar Shahnawazi", color = Muted, fontSize = 12.sp)
                Text("نسخه ${BuildConfig.VERSION_NAME}", color = Muted, fontSize = 11.sp)
            }
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = PanelAlt),
        ) {
            Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("ارتباط با سازنده", color = Accent, fontWeight = FontWeight.Bold)
                Text(
                    "اطلاعات تماس رسمی هنوز توسط مالک محصول ثبت نشده است. این بخش برای افزودن اطلاعات تأییدشده آماده است و هیچ مقدار ساختگی نمایش نمی‌دهد.",
                    color = Muted,
                    fontSize = 12.sp,
                )
                Text("ایمیل: در دسترس نیست", color = Muted, fontSize = 11.sp)
                Text("وب‌سایت: در دسترس نیست", color = Muted, fontSize = 11.sp)
                Text("شبکه اجتماعی: در دسترس نیست", color = Muted, fontSize = 11.sp)
            }
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = PanelAlt),
        ) {
            Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.Security, contentDescription = null, tint = Accent)
                    Text("  امنیت و محدودیت‌ها", color = Color.White, fontWeight = FontWeight.Bold)
                }
                Text("• Kill switch توسط Android برای این نوع VpnService به‌صورت قابل‌اعتماد پشتیبانی نمی‌شود و پیاده‌سازی نشده است.", color = Muted, fontSize = 11.sp)
                Text("• Split tunneling و انتخاب برنامه‌ها پیاده‌سازی نشده است.", color = Muted, fontSize = 11.sp)
                Text("• آمار ترافیک، پینگ و سرعت چون منبع قابل‌اعتماد متصل نیست نمایش داده نمی‌شوند.", color = Muted, fontSize = 11.sp)
                Text("• پیکربندی‌ها پیش از اجرا از نظر TLS، DNS و مسیر خروج اعتبارسنجی می‌شوند.", color = Muted, fontSize = 11.sp)
            }
        }

        if (BuildConfig.DEBUG) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = Panel),
            ) {
                Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { showAdvanced = !showAdvanced }) {
                        Text(if (showAdvanced) "بستن ابزار پیشرفته (Debug)" else "ابزار پیشرفته (Debug)", color = Accent)
                    }
                    if (showAdvanced) {
                        Text(
                            "تبدیل اشتراک فقط برای آزمون محلی است. لینک محرمانه را در مخزن، پنل یا گزارش‌ها قرار نده. پشتیبانی لینک: VLESS، Trojan، VMess، Shadowsocks؛ ShadowTLS فقط از طریق JSON مدیریت‌شده.",
                            color = Muted,
                            fontSize = 11.sp,
                        )
                        OutlinedTextField(
                            value = viewModel.conversionUrl,
                            onValueChange = viewModel::updateConversionUrl,
                            modifier = Modifier.fillMaxWidth(),
                            label = { Text("لینک HTTPS اشتراک آزمایشی") },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                        )
                        Button(
                            onClick = { viewModel.convertSubscription() },
                            enabled = !viewModel.conversionBusy &&
                                viewModel.conversionUrl.startsWith("https://", ignoreCase = true),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(if (viewModel.conversionBusy) "در حال دریافت و تبدیل..." else "دریافت و تبدیل روی دستگاه")
                        }
                        if (viewModel.conversionMessage.isNotBlank()) {
                            Text(viewModel.conversionMessage, color = Muted, fontSize = 12.sp)
                        }
                        if (viewModel.convertedConfig.isNotBlank()) {
                            OutlinedTextField(
                                value = viewModel.convertedConfig,
                                onValueChange = {},
                                modifier = Modifier.fillMaxWidth(),
                                label = { Text("پیکربندی sing-box") },
                                readOnly = true,
                                minLines = 4,
                                maxLines = 8,
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(
                                    onClick = {
                                        clipboard.setText(AnnotatedString(viewModel.convertedConfig))
                                        viewModel.clearConvertedConfig()
                                    },
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text("کپی")
                                }
                                Button(
                                    onClick = {
                                        viewModel.connectManualConfig(viewModel.convertedConfig) {
                                                config, apiBaseUrl, apiToken, serverId ->
                                            onConfigReady(config, apiBaseUrl, apiToken, serverId)
                                        }
                                    },
                                    enabled = !viewModel.tunnelActive,
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text("اتصال آزمایشی")
                                }
                            }
                        }
                    }
                }
            }
        }

        TextButton(onClick = onShowLicenses) {
            Text("مجوزها و کتابخانه‌های متن‌باز", color = Accent)
        }
        Text(
            "MS VPN · Team Masir · Software Development Team",
            color = Muted,
            fontSize = 10.sp,
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

@Composable
private fun BrandHeader(title: String, subtitle: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top,
    ) {
        Column {
            Text("MS VPN", color = Accent, fontSize = 18.sp, fontWeight = FontWeight.Bold)
            Text(title, color = Color.White, fontSize = 24.sp, fontWeight = FontWeight.Bold)
            Text(subtitle, color = Muted, fontSize = 12.sp)
        }
        Text("Team Masir", color = Muted, fontSize = 11.sp)
    }
}

@Composable
private fun SetupPrompt(onOpenAccount: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = Panel),
    ) {
        Column(Modifier.fillMaxWidth().padding(20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("حساب تنظیم نشده است", color = Color.White, fontSize = 16.sp, fontWeight = FontWeight.Bold)
            Text(
                "برای دریافت فهرست سرورها و وضعیت اشتراک، آدرس HTTPS سرور API و توکن حساب را در بخش حساب وارد کن.",
                color = Muted,
                fontSize = 12.sp,
            )
            Button(onClick = onOpenAccount) { Text("رفتن به حساب") }
        }
    }
}

@Composable
private fun InfoCard(title: String, body: String) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = PanelAlt),
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Text(title, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 13.sp)
            Text(body, color = Muted, fontSize = 12.sp)
        }
    }
}

@Composable
private fun Badge(text: String, color: Color) {
    Box(
        modifier = Modifier
            .background(color.copy(alpha = 0.16f), RoundedCornerShape(999.dp))
            .padding(horizontal = 9.dp, vertical = 4.dp)
    ) {
        Text(text, color = color, fontSize = 10.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
private fun StatusLine(label: String, value: String, valueColor: Color = Color.White) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(label, color = Muted, fontSize = 12.sp)
        Text(value, color = valueColor, fontSize = 13.sp, fontWeight = FontWeight.Bold)
    }
}

private fun defaultStatusMessage(state: VpnConnectionState): String = when (state) {
    VpnConnectionState.DISCONNECTED -> "برای شروع، یک سرور انتخاب کن و اتصال را برقرار کن."
    VpnConnectionState.CONNECTING -> "در حال راه‌اندازی هسته و ساخت رابط TUN..."
    VpnConnectionState.TUNNEL_ESTABLISHED -> "تونل برقرار است، اما عبور ترافیک تأیید نشده است."
    VpnConnectionState.TRAFFIC_VERIFIED -> "عبور ترافیک با آزمون داده‌ای تأیید شد."
    VpnConnectionState.FAILED -> "اتصال ناموفق بود؛ پیام و کد خطا را بررسی کن."
}

private fun wireStateOf(status: VpnStatus): String = when (status.state) {
    VpnConnectionState.DISCONNECTED -> "disconnected"
    VpnConnectionState.CONNECTING -> "connecting"
    VpnConnectionState.TUNNEL_ESTABLISHED -> "tunnel_established"
    VpnConnectionState.TRAFFIC_VERIFIED -> "traffic_verified"
    VpnConnectionState.FAILED -> "failed"
}

private fun formatDateTime(epochSeconds: Long): String {
    val formatter = DateTimeFormatter.ofPattern("yyyy/MM/dd HH:mm", Locale.US)
    val text = Instant.ofEpochSecond(epochSeconds)
        .atZone(ZoneId.systemDefault())
        .format(formatter)
    return text.toPersianDigits()
}

private fun formatDuration(seconds: Long): String {
    val safe = seconds.coerceAtLeast(0)
    val hours = safe / 3600
    val minutes = (safe % 3600) / 60
    val remainingSeconds = safe % 60
    val text = if (hours > 0) {
        "$hours ساعت و $minutes دقیقه"
    } else if (minutes > 0) {
        "$minutes دقیقه و $remainingSeconds ثانیه"
    } else {
        "$remainingSeconds ثانیه"
    }
    return text.toPersianDigits()
}

private fun String.toPersianDigits(): String = map { character ->
    if (character in '0'..'9') ('۰'.code + (character - '0')).toChar() else character
}.joinToString("")
