package ir.customer.vpn.tunnel

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkRequest
import android.net.NetworkCapabilities
import android.os.Handler
import android.os.HandlerThread
import android.system.OsConstants
import io.nekohasekai.libbox.NetworkInterface as LibboxNetworkInterface
import java.net.Inet6Address
import java.net.NetworkInterface as JavaNetworkInterface
import java.util.Collections
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.util.Log
import io.nekohasekai.libbox.BridgeOptions
import io.nekohasekai.libbox.BridgeSession
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NeighborUpdateListener
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.Notification as LibboxNotification
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.PlatformUser
import io.nekohasekai.libbox.ShellSession
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.SystemProxyStatus
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import ir.customer.vpn.api.ApiException
import ir.customer.vpn.api.ServerApi
import ir.customer.vpn.api.TrialSession
import ir.customer.vpn.config.SingBoxConfigValidator
import ir.customer.vpn.ui.UserFacingError
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Minimal libbox host for the app's first tunnel slice.
 *
 * It only starts sing-box when it receives a validated sing-box JSON document.
 * Share-link conversion and remote subscription selection remain separate steps.
 */
class CustomerVpnService : VpnService(), PlatformInterface, CommandServerHandler {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycleMutex = Mutex()
    private val lifecycleGate = LifecycleGate()
    @Volatile private var commandServer: CommandServer? = null
    @Volatile private var tunDescriptor: android.os.ParcelFileDescriptor? = null
    private var sessionApi: ServerApi? = null
    private var trialSessionId: String? = null
    @Volatile private var heartbeatJob: Job? = null

    // sing-box needs an accurate view of the underlying Android network to
    // select the correct egress interface and react to Wi-Fi/mobile handovers.
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private val networkMonitorLock = Any()
    @Volatile private var defaultInterfaceListener: InterfaceUpdateListener? = null
    @Volatile private var defaultNetwork: Network? = null
    private var defaultNetworkCallback: ConnectivityManager.NetworkCallback? = null
    private var networkCallbackThread: HandlerThread? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                val commandToken = lifecycleGate.issue()
                serviceScope.launch {
                    lifecycleMutex.withLock {
                        // A newer connect supersedes this disconnect; tearing the
                        // tunnel down here would undo the user's latest action.
                        if (!lifecycleGate.isCurrent(commandToken)) return@withLock
                        heartbeatJob?.cancel()
                        heartbeatJob = null
                        val api = sessionApi
                        val sessionId = trialSessionId
                        sessionApi = null
                        trialSessionId = null
                        // Drop the tunnel before the best-effort server call so a
                        // slow or unreachable API cannot keep traffic flowing.
                        stopCore()
                        publishStatus("disconnected", "اتصال قطع شد.")
                        // Remove the foreground state while still holding the lock.
                        // Releasing it first lets a newer connect re-post its
                        // notification and then lose it to this removal.
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf(startId)
                        if (api != null && sessionId != null) {
                            runCatching { api.stopSession(sessionId) }
                        }
                    }
                }
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                // startForegroundService() callers require startForeground()
                // within a few seconds, even when validation fails below.
                if (!startAsForeground()) {
                    publishStatus("failed", UserFacingError.FOREGROUND_START_FAILED)
                    runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                val commandToken = lifecycleGate.issue()
                val config = intent.getStringExtra(EXTRA_CONFIG_JSON)
                if (config.isNullOrBlank()) {
                    publishStatus("failed", "پیکربندی اتصال خالی است.")
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                publishStatus("connecting", "در حال راه‌اندازی تونل VPN...")
                val apiBase = intent.getStringExtra(EXTRA_API_BASE_URL).orEmpty()
                val apiToken = intent.getStringExtra(EXTRA_API_TOKEN).orEmpty()
                val api = if (apiBase.isNotBlank() && apiToken.isNotBlank()) {
                    runCatching { ServerApi(apiBase, apiToken) }.getOrNull()
                } else null
                if ((apiBase.isBlank()) != (apiToken.isBlank()) || (apiBase.isNotBlank() && api == null)) {
                    publishStatus("failed", "اطلاعات API برای محدودیت زمانی معتبر نیست.")
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                serviceScope.launch {
                    lifecycleMutex.withLock {
                        // A disconnect or a newer connect was issued while this
                        // request was queued; the latest command owns the state.
                        if (!lifecycleGate.isCurrent(commandToken)) return@withLock
                        // Re-post under the lock. An older disconnect that passed
                        // its own gate check before this command was issued can
                        // still be tearing the foreground state down, so the
                        // newest command must re-assert it after that teardown.
                        if (!startAsForeground()) {
                            publishStatus("failed", UserFacingError.FOREGROUND_START_FAILED)
                            runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
                            stopSelf(startId)
                            return@withLock
                        }
                        var startedSession: TrialSession? = null
                        var coreStartedByThisRequest = false
                        var preserveExistingTunnel = false
                        try {
                            if (commandServer != null) {
                                preserveExistingTunnel = true
                                error("اتصال VPN از قبل فعال است؛ ابتدا آن را قطع کنید.")
                            }
                            // Validate before creating a server session or touching
                            // MTU normalization/native libbox validation.
                            SingBoxConfigValidator.validate(config)
                            startedSession = api?.startSession()
                            startCore(config)
                            coreStartedByThisRequest = true
                            sessionApi = api
                            trialSessionId = startedSession?.sessionId
                            if (api != null && startedSession != null) startHeartbeat(api, startedSession, commandToken)
                            publishStatus(
                                "started",
                                if (startedSession != null) "اتصال راه‌اندازی شد؛ زمان مجاز از سرور کنترل می‌شود."
                                else "سرویس VPN راه‌اندازی شد؛ عبور واقعی ترافیک هنوز باید روی دستگاه آزمایش شود."
                            )
                            updateForegroundNotification("تونل VPN فعال است")
                        } catch (error: Throwable) {
                            if (error is VirtualMachineError || error is ThreadDeath) throw error
                            Log.e(TAG, "VPN start failed (${error.javaClass.simpleName})")
                            if (api != null && startedSession != null) {
                                runCatching { api.stopSession(startedSession.sessionId) }
                            }
                            if (coreStartedByThisRequest) stopCore()
                            val stillCurrent = lifecycleGate.isCurrent(commandToken)
                            if (preserveExistingTunnel) {
                                if (stillCurrent) {
                                    publishStatus("started", "اتصال VPN از قبل فعال است؛ اتصال فعلی حفظ شد.")
                                }
                            } else if (stillCurrent) {
                                publishStatus("failed", UserFacingError.forVpnStart(error))
                                stopForeground(STOP_FOREGROUND_REMOVE)
                                stopSelf(startId)
                            }
                        }
                    }
                }
                return START_NOT_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    private fun startHeartbeat(api: ServerApi, session: TrialSession, generation: Long) {
        heartbeatJob?.cancel()
        heartbeatJob = serviceScope.launch {
            var consecutiveFailures = 0
            while (isActive) {
                delay(30_000)
                try {
                    val status = api.heartbeat(session.sessionId)
                    consecutiveFailures = 0
                    if (!status.active || status.remainingSeconds <= 0) {
                        lifecycleMutex.withLock {
                            if (!lifecycleGate.isCurrent(generation)) return@withLock
                            stopCore()
                            sessionApi = null
                            trialSessionId = null
                            heartbeatJob = null
                            publishStatus("trial_expired", "مهلت دسترسی پایان یافت؛ اتصال قطع شد.")
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelf()
                        }
                        break
                    }
                } catch (error: CancellationException) {
                    // Cancellation is normal during disconnect/teardown; never
                    // treat it as a failed heartbeat and never run cleanup.
                    throw error
                } catch (error: Exception) {
                    // An authoritative 401/403/404 is not a transient network
                    // failure: the server has already ended the entitlement or
                    // the session, so tear the tunnel down on the first response.
                    if (error is ApiException && error.isTerminalSessionFailure) {
                        lifecycleMutex.withLock {
                            if (!lifecycleGate.isCurrent(generation)) return@withLock
                            stopCore()
                            sessionApi = null
                            trialSessionId = null
                            heartbeatJob = null
                            runCatching { api.stopSession(session.sessionId) }
                            val message = if (error.isAuthorizationFailure) {
                                "دسترسی این حساب منقضی یا لغو شده است؛ اتصال قطع شد."
                            } else {
                                "نشست VPN دیگر معتبر نیست؛ اتصال قطع شد."
                            }
                            publishStatus("trial_expired", message)
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelf()
                        }
                        break
                    }
                    consecutiveFailures += 1
                    Log.w(TAG, "Session heartbeat failed (${error.javaClass.simpleName})")
                    if (consecutiveFailures >= 3) {
                        lifecycleMutex.withLock {
                            if (!lifecycleGate.isCurrent(generation)) return@withLock
                            stopCore()
                            sessionApi = null
                            trialSessionId = null
                            heartbeatJob = null
                            runCatching { api.stopSession(session.sessionId) }
                            publishStatus("session_unverified", "ارتباط با سرور مجوز برقرار نشد؛ برای جلوگیری از ادامه دسترسی، اتصال قطع شد.")
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelf()
                        }
                        break
                    }
                }
            }
        }
    }

    private fun validateNativeConfig(config: String) {
        val hasTun = try {
            Libbox.checkConfig(config)
            Libbox.hasTunInbound(config)
        } catch (error: Throwable) {
            if (error is VirtualMachineError || error is ThreadDeath) throw error
            Log.e(TAG, "sing-box rejected config (${error.javaClass.simpleName})")
            throw IllegalArgumentException(
                "پیکربندی sing-box توسط هسته رد شد؛ گزینه‌های اتصال را بررسی کنید."
            )
        }
        check(hasTun) { "پیکربندی sing-box باید ورودی TUN داشته باشد." }
    }

    private fun startCore(config: String) {
        check(prepare(this) == null) { "مجوز VPN اندروید صادر نشده است." }
        check(commandServer == null) { "سرویس VPN از قبل فعال است." }
        SingBoxConfigValidator.validate(config)
        val safeConfig = TunMtu.normalizeConfig(config)
        validateNativeConfig(safeConfig)

        val setup = io.nekohasekai.libbox.SetupOptions().apply {
            basePath = filesDir.absolutePath
            workingPath = filesDir.absolutePath
            tempPath = cacheDir.absolutePath
            fixAndroidStack = shouldFixAndroidStack(Build.VERSION.SDK_INT)
            logMaxLines = 1000
            debug = false
            appVersion = "1"
            appMarketingVersion = "0.1.0"
        }
        synchronized(setupLock) {
            if (!libboxInitialized) {
                Libbox.setup(setup)
                libboxInitialized = true
            }
        }

        val server = CommandServer(this, this)
        try {
            server.start()
            // Publish the core before starting the service so a serviceStop
            // callback that fires during startup can find and close this exact
            // instance instead of leaving a dead core behind.
            commandServer = server
            server.startOrReloadService(safeConfig, OverrideOptions())
            // Do not report a successful VPN start merely because the libbox
            // command returned. Android VPN is active only after TUN establishment.
            check(tunDescriptor != null) {
                "هسته sing-box اجرا شد اما رابط TUN اندروید ساخته نشد؛ پیکربندی ورودی TUN را بررسی کنید."
            }
            Log.i(TAG, "sing-box service started with Android TUN established")
        } catch (error: Throwable) {
            if (commandServer === server) commandServer = null
            runCatching { server.closeService() }
            runCatching { server.close() }
            runCatching { tunDescriptor?.close() }
            tunDescriptor = null
            synchronized(networkMonitorLock) { stopDefaultInterfaceMonitorLocked() }
            throw error
        }
    }

    private fun stopCore() {
        val server = commandServer
        commandServer = null
        if (server != null) {
            runCatching { server.closeService() }
                .onFailure { Log.w(TAG, "sing-box close service failed (${it.javaClass.simpleName})") }
            runCatching { server.close() }
                .onFailure { Log.w(TAG, "sing-box close failed (${it.javaClass.simpleName})") }
        }
        runCatching { tunDescriptor?.close() }
        tunDescriptor = null
        synchronized(networkMonitorLock) { stopDefaultInterfaceMonitorLocked() }
    }

    override fun onRevoke() {
        // VPN consent was revoked: supersede any connect that is still queued.
        lifecycleGate.invalidate()
        serviceScope.launch {
            lifecycleMutex.withLock {
                heartbeatJob?.cancel()
                heartbeatJob = null
                val api = sessionApi
                val sessionId = trialSessionId
                sessionApi = null
                trialSessionId = null
                // Local teardown first; the server notification is best effort.
                stopCore()
                publishStatus("disconnected", "مجوز VPN لغو شد.")
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                if (api != null && sessionId != null) {
                    runCatching { api.stopSession(sessionId) }
                }
            }
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        // Supersede queued connect work so it cannot start a new tunnel while
        // the service is being torn down.
        lifecycleGate.invalidate()
        heartbeatJob?.cancel()
        serviceScope.launch {
            try {
                lifecycleMutex.withLock {
                    // Re-read session state inside the lock: a connect that had
                    // already passed its gate check may have created a session
                    // and heartbeat after onDestroy() began.
                    heartbeatJob?.cancel()
                    heartbeatJob = null
                    val api = sessionApi
                    val sessionId = trialSessionId
                    sessionApi = null
                    trialSessionId = null
                    stopCore()
                    if (api != null && sessionId != null) {
                        runCatching { api.stopSession(sessionId) }
                    }
                }
            } finally {
                // Cancel only after local teardown has run; cancelling earlier
                // would skip stopCore() and leak the engine/TUN descriptor.
                serviceScope.cancel()
            }
        }
        super.onDestroy()
    }

    override fun onBind(intent: Intent): IBinder? = super.onBind(intent)

    // PlatformInterface: Android TUN descriptor handoff.
    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    override fun autoDetectInterfaceControl(fd: Int) {
        if (!protect(fd)) error("android: failed to protect sing-box socket")
    }

    override fun openTun(options: TunOptions): Int {
        check(prepare(this) == null) { "android: VPN permission missing" }
        val builder = Builder().setSession("Customer VPN")

        val ipv4 = options.inet4Address
        while (ipv4.hasNext()) {
            val prefix = ipv4.next()
            builder.addAddress(prefix.address(), prefix.prefix())
        }

        val ipv6 = options.inet6Address
        while (ipv6.hasNext()) {
            val prefix = ipv6.next()
            builder.addAddress(prefix.address(), prefix.prefix())
        }

        if (options.autoRoute) {
            if (options.dnsMode.value != Libbox.DNSModeDisabled) {
                val dns = options.dnsServerAddress
                while (dns.hasNext()) builder.addDnsServer(dns.next())
            }
            val routes4 = options.inet4RouteRange
            while (routes4.hasNext()) {
                val prefix = routes4.next()
                builder.addRoute(prefix.address(), prefix.prefix())
            }
            val routes6 = options.inet6RouteRange
            while (routes6.hasNext()) {
                val prefix = routes6.next()
                builder.addRoute(prefix.address(), prefix.prefix())
            }
        }

        // Clamp unusually large imported MTUs to a mobile-safe value.
        val effectiveMtu = TunMtu.clamp(options.mtu)
        builder.setMtu(effectiveMtu)
        val descriptor = try {
            builder.establish()
        } catch (error: Exception) {
            Log.e(TAG, "Android TUN establish threw ${error.javaClass.simpleName}")
            throw error
        } ?: error("android: failed to establish VPN TUN interface")
        runCatching { tunDescriptor?.close() }
        tunDescriptor = descriptor
        Log.i(TAG, "Android TUN established (mtu=$effectiveMtu)")
        return descriptor.fd
    }

    override fun localDNSTransport(): LocalDNSTransport? = null
    override fun findConnectionOwner(ipProtocol: Int, sourceAddress: String, sourcePort: Int, destinationAddress: String, destinationPort: Int): ConnectionOwner? = null
    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        synchronized(networkMonitorLock) {
            if (defaultInterfaceListener === listener && defaultNetworkCallback != null) return
            stopDefaultInterfaceMonitorLocked()
            defaultInterfaceListener = listener
            val thread = HandlerThread("customer-vpn-network-monitor").apply { start() }
            networkCallbackThread = thread
            val callback = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = refreshEgress()

                override fun onLost(network: Network) = refreshEgress()

                override fun onUnavailable() {
                    defaultNetwork = null
                    notifyDefaultInterface(null)
                }

                override fun onLinkPropertiesChanged(network: Network, linkProperties: android.net.LinkProperties) =
                    refreshEgress()

                override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) =
                    refreshEgress()
            }
            defaultNetworkCallback = callback
            try {
                val handler = Handler(thread.looper)
                val request = NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build()
                // Since Android P the default-network callback can report the VPN
                // interface itself. Use a best-matching/requested non-VPN network
                // on P+, matching the upstream sing-box Android host.
                when {
                    Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ->
                        connectivity.registerBestMatchingNetworkCallback(request, callback, handler)
                    Build.VERSION.SDK_INT >= Build.VERSION_CODES.P ->
                        connectivity.requestNetwork(request, callback, handler)
                    else ->
                        connectivity.registerDefaultNetworkCallback(callback, handler)
                }
                defaultNetwork = findUsableEgress()
            } catch (error: Exception) {
                // Reset every field through the same teardown path so a failed
                // registration cannot leave a stale callback or listener behind.
                stopDefaultInterfaceMonitorLocked()
                throw error
            }
        }
        notifyDefaultInterface(defaultNetwork)
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        synchronized(networkMonitorLock) {
            if (defaultInterfaceListener !== listener) return
            stopDefaultInterfaceMonitorLocked()
        }
    }

    private fun stopDefaultInterfaceMonitorLocked() {
        defaultNetworkCallback?.let { callback ->
            runCatching { connectivity.unregisterNetworkCallback(callback) }
        }
        defaultNetworkCallback = null
        defaultInterfaceListener = null
        defaultNetwork = null
        networkCallbackThread?.quitSafely()
        networkCallbackThread = null
    }

    private fun factsOf(network: Network?): NetworkEgress.Facts? {
        if (network == null) return null
        val capabilities = runCatching { connectivity.getNetworkCapabilities(network) }.getOrNull()
            ?: return null
        return NetworkEgress.Facts(
            hasInternet = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
            validated = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
            isVpn = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
            transportRank = NetworkEgress.rankOf(
                hasWifi = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
                hasEthernet = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET),
                hasCellular = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
            )
        )
    }

    private fun isUsableEgress(network: Network?): Boolean {
        val facts = factsOf(network) ?: return false
        return NetworkEgress.isUsable(facts)
    }

    private fun interfaceKey(network: Network): String =
        runCatching { connectivity.getLinkProperties(network)?.interfaceName.orEmpty() }
            .getOrDefault("")

    private fun findUsableEgress(): Network? {
        val candidates = runCatching { connectivity.allNetworks }
            .getOrDefault(emptyArray())
            .mapNotNull { network ->
                val facts = factsOf(network) ?: return@mapNotNull null
                NetworkEgress.Candidate(network, facts, interfaceKey(network))
            }
        val active = runCatching { connectivity.activeNetwork }.getOrNull()
        return NetworkEgress.selectDefault(active, factsOf(active), candidates)
    }

    private fun refreshEgress() {
        val network = findUsableEgress()
        defaultNetwork = network
        notifyDefaultInterface(network)
    }

    private fun notifyDefaultInterface(network: Network?) {
        val listener = defaultInterfaceListener ?: return
        if (!isUsableEgress(network)) {
            listener.updateDefaultInterface("", -1, false, false)
            return
        }
        val interfaceName = runCatching {
            connectivity.getLinkProperties(network)?.interfaceName.orEmpty()
        }.getOrDefault("")
        val interfaceIndex = if (interfaceName.isBlank()) -1 else runCatching {
            JavaNetworkInterface.getByName(interfaceName)?.index ?: -1
        }.getOrDefault(-1)
        if (defaultInterfaceListener !== listener) return
        if (interfaceName.isBlank() || interfaceIndex < 0) {
            listener.updateDefaultInterface("", -1, false, false)
        } else {
            listener.updateDefaultInterface(interfaceName, interfaceIndex, false, false)
        }
    }

    override fun getInterfaces(): NetworkInterfaceIterator {
        val javaInterfaces = runCatching {
            val enumeration = JavaNetworkInterface.getNetworkInterfaces()
            if (enumeration == null) emptyList() else Collections.list(enumeration)
        }.getOrDefault(emptyList())

        val interfaces = mutableListOf<LibboxNetworkInterface>()
        for (network in runCatching { connectivity.allNetworks }.getOrDefault(emptyArray())) {
            // Only validated, non-VPN networks with internet access may be
            // advertised as a physical egress to the core.
            if (!isUsableEgress(network)) continue
            val capabilities = runCatching { connectivity.getNetworkCapabilities(network) }.getOrNull() ?: continue
            val properties = runCatching { connectivity.getLinkProperties(network) }.getOrNull() ?: continue
            val name = properties.interfaceName?.takeIf { it.isNotBlank() } ?: continue
            if (name.startsWith("tun", ignoreCase = true)) continue
            val javaInterface = javaInterfaces.firstOrNull { it.name == name } ?: continue

            val addresses = javaInterface.interfaceAddresses.mapNotNull { entry ->
                val address = entry.address ?: return@mapNotNull null
                val host = if (address is Inet6Address) {
                    runCatching { Inet6Address.getByAddress(address.address).hostAddress }.getOrNull()
                } else {
                    address.hostAddress
                }
                host?.let { "$it/${entry.networkPrefixLength}" }
            }
            val gateways = properties.routes
                .filter { it.destination.prefixLength == 0 }
                .mapNotNull { it.gateway }
                .filterNot { it.isAnyLocalAddress }
                .mapNotNull { it.hostAddress }
            var flags = 0
            if (capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                flags = flags or OsConstants.IFF_UP or OsConstants.IFF_RUNNING
            }
            if (javaInterface.isLoopback) flags = flags or OsConstants.IFF_LOOPBACK
            if (javaInterface.isPointToPoint) flags = flags or OsConstants.IFF_POINTOPOINT
            if (runCatching { javaInterface.supportsMulticast() }.getOrDefault(false)) {
                flags = flags or OsConstants.IFF_MULTICAST
            }

            val boxInterface = LibboxNetworkInterface().apply {
                this.name = name
                index = javaInterface.index
                mtu = runCatching { javaInterface.mtu }.getOrDefault(1500)
                this.addresses = StringListIterator(addresses)
                dnsServer = StringListIterator(properties.dnsServers.mapNotNull { it.hostAddress })
                gateway = StringListIterator(gateways)
                type = when {
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                    else -> Libbox.InterfaceTypeOther
                }
                this.flags = flags
                metered = !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            }
            interfaces.add(boxInterface)
        }
        return NetworkInterfaceListIterator(interfaces.iterator())
    }
    override fun underNetworkExtension(): Boolean = false
    override fun includeAllNetworks(): Boolean = false
    override fun readWIFIState(): WIFIState? = null
    override fun clearDNSCache() = Unit
    override fun sendNotification(notification: LibboxNotification) = Unit
    override fun cancelNotification(identifier: String, typeID: Int) = Unit
    override fun startNeighborMonitor(listener: NeighborUpdateListener?) = Unit
    override fun closeNeighborMonitor(listener: NeighborUpdateListener?) = Unit
    override fun registerMyInterface(name: String?) = Unit
    override fun usePlatformShell(): Boolean = false
    override fun checkPlatformShell() = Unit
    override fun openShellSession(user: PlatformUser?, command: String?, environ: StringIterator?, term: String?, rows: Int, cols: Int): ShellSession =
        throw UnsupportedOperationException("Shell integration is not enabled")
    override fun lookupUser(username: String?): PlatformUser =
        throw UnsupportedOperationException("User lookup is not enabled")
    override fun lookupSFTPServer(): String = ""
    override fun readSystemSSHHostKey(): String = ""
    override fun tailscaleHostname(): String = "Customer VPN"
    override fun usePlatformBridge(): Boolean = false
    override fun createBridge(options: BridgeOptions?): BridgeSession =
        throw UnsupportedOperationException("Bridge integration is not enabled")

    private class StringListIterator(values: List<String>) : StringIterator {
        private val values = values.toList()
        private val iterator = this.values.iterator()
        override fun len(): Int = values.size
        override fun hasNext(): Boolean = iterator.hasNext()
        override fun next(): String = iterator.next()
    }

    private class NetworkInterfaceListIterator(
        private val iterator: Iterator<LibboxNetworkInterface>
    ) : NetworkInterfaceIterator {
        override fun hasNext(): Boolean = iterator.hasNext()
        override fun next(): LibboxNetworkInterface = iterator.next()
    }

    // CommandServerHandler callbacks.
    override fun serviceStop() {
        // This callback can arrive from sing-box while another lifecycle
        // operation is already holding lifecycleMutex (including closeService).
        // Defer all shared-state mutation so the callback never races connect,
        // disconnect, heartbeat expiry, or Android service teardown.
        //
        // The stopped core instance, not a command generation, decides what may
        // be torn down: a generation token goes stale as soon as a newer command
        // is issued while this callback waits for the lock, which would drop the
        // cleanup and leave a dead CommandServer behind.
        val stoppedServer = commandServer
        if (stoppedServer == null) return
        serviceScope.launch {
            lifecycleMutex.withLock {
                if (!CoreStopTarget.shouldStop(stoppedServer, commandServer)) return@withLock
                commandServer = null
                runCatching { stoppedServer.closeService() }
                    .onFailure { Log.w(TAG, "sing-box close service failed (${it.javaClass.simpleName})") }
                runCatching { stoppedServer.close() }
                    .onFailure { Log.w(TAG, "sing-box close failed (${it.javaClass.simpleName})") }
                runCatching { tunDescriptor?.close() }
                tunDescriptor = null
                synchronized(networkMonitorLock) { stopDefaultInterfaceMonitorLocked() }

                heartbeatJob?.cancel()
                heartbeatJob = null

                val api = sessionApi
                val sessionId = trialSessionId
                sessionApi = null
                trialSessionId = null
                publishStatus("disconnected", "سرویس VPN متوقف شد.")
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                if (api != null && sessionId != null) {
                    runCatching { api.stopSession(sessionId) }
                }
            }
        }
    }

    override fun serviceReload() {
        // Reload is intentionally controlled by the app's connection controller.
    }

    override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus().apply {
        available = false
        enabled = false
    }

    override fun setSystemProxyEnabled(enabled: Boolean) = Unit
    override fun triggerNativeCrash() = Unit
    override fun writeDebugMessage(message: String?) {
        // sing-box diagnostics may contain server addresses or other sensitive
        // configuration details. Keep raw engine messages out of logcat.
        Log.d(TAG, "sing-box diagnostic event received")
    }
    override fun connectSSHAgent(): Int = -1

    private fun publishStatus(state: String, message: String) {
        ConnectionStateStore.publish(state, message)
        sendBroadcast(
            Intent(ACTION_STATUS)
                .setPackage(packageName)
                .putExtra(EXTRA_STATUS_STATE, state)
                .putExtra(EXTRA_STATUS_MESSAGE, message)
        )
    }

    private fun buildNotification(text: String): Notification =
        Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Customer VPN")
            .setContentText(text)
            .setOngoing(true)
            .build()

    private fun startAsForeground(): Boolean = try {
        val notification = buildNotification("در حال آماده‌سازی اتصال")
        // The three-argument startForeground() needs API 29 and the special-use
        // type needs API 34. The explicit version check also lets lint verify it.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
        true
    } catch (error: RuntimeException) {
        // Android 12+ can reject a foreground start when the app is not in a
        // valid state. Report a fixed message instead of crashing the service.
        Log.e(TAG, "Foreground service start failed (${error.javaClass.simpleName})")
        false
    }

    /** Replaces the "preparing" notification once the tunnel is actually up. */
    private fun updateForegroundNotification(text: String) {
        runCatching {
            getSystemService(NotificationManager::class.java)
                ?.notify(NOTIFICATION_ID, buildNotification(text))
        }
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "VPN connection", NotificationManager.IMPORTANCE_LOW)
        )
    }

    companion object {
        const val ACTION_CONNECT = "ir.customer.vpn.action.CONNECT"
        const val ACTION_DISCONNECT = "ir.customer.vpn.action.DISCONNECT"
        const val EXTRA_CONFIG_JSON = "ir.customer.vpn.extra.CONFIG_JSON"
        const val EXTRA_API_BASE_URL = "ir.customer.vpn.extra.API_BASE_URL"
        const val EXTRA_API_TOKEN = "ir.customer.vpn.extra.API_TOKEN"
        const val ACTION_STATUS = "ir.customer.vpn.action.STATUS"
        const val EXTRA_STATUS_STATE = "ir.customer.vpn.extra.STATUS_STATE"
        const val EXTRA_STATUS_MESSAGE = "ir.customer.vpn.extra.STATUS_MESSAGE"
        private const val CHANNEL_ID = "customer_vpn_connection"
        private const val NOTIFICATION_ID = 4101
        private const val TAG = "CustomerVpnService"
        private val setupLock = Any()
        @Volatile private var libboxInitialized = false
    }
}
