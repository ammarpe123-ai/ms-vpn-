package ir.customer.vpn.tunnel

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.OsConstants
import android.util.Log
import androidx.annotation.RequiresApi
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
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
import io.nekohasekai.libbox.Notification
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.PlatformUser
import io.nekohasekai.libbox.RoutePrefix
import io.nekohasekai.libbox.RoutePrefixIterator
import io.nekohasekai.libbox.SetupOptions
import io.nekohasekai.libbox.ShellSession
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.SystemProxyStatus
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import ir.customer.vpn.MainActivity
import ir.customer.vpn.R
import ir.customer.vpn.api.ApiHttpException
import ir.customer.vpn.api.ConnectivityProbe
import ir.customer.vpn.api.ServerApi
import ir.customer.vpn.config.SingBoxConfigSecurityValidator
import java.net.InetSocketAddress
import java.net.NetworkInterface as JavaNetworkInterface
import java.util.Collections
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Android VPN host for the pinned libbox core.
 *
 * Lifecycle contract:
 *  - the service enters the foreground before touching native state;
 *  - a single process-wide [CoreGate] token guards the one native core;
 *  - `TUNNEL_ESTABLISHED` is published only after both the core returned from its
 *    blocking start and Android created a real TUN descriptor;
 *  - a startup watchdog closes the core and the service if start-up overruns;
 *  - nothing here claims proxy egress or internet access.
 *
 * Managed connections additionally hold a server-issued session lease. The lease is
 * started before the tunnel is reported usable, heartbeated while it is up, and
 * stopped on disconnect, so the backend can enforce expiry and the free allowance.
 */
class CustomerVpnService : VpnService(), PlatformInterface {

    companion object {
        const val ACTION_CONNECT = "ir.customer.vpn.action.CONNECT"
        const val ACTION_DISCONNECT = "ir.customer.vpn.action.DISCONNECT"
        const val ACTION_STATUS = "ir.customer.vpn.action.STATUS"

        const val EXTRA_CONFIG_JSON = "ir.customer.vpn.extra.CONFIG_JSON"
        const val EXTRA_API_BASE_URL = "ir.customer.vpn.extra.API_BASE_URL"
        const val EXTRA_API_TOKEN = "ir.customer.vpn.extra.API_TOKEN"
        const val EXTRA_SERVER_ID = "ir.customer.vpn.extra.SERVER_ID"
        const val EXTRA_STARTUP_TIMEOUT_MS = "ir.customer.vpn.extra.STARTUP_TIMEOUT_MS"

        const val EXTRA_STATUS_STATE = "ir.customer.vpn.extra.STATUS_STATE"
        const val EXTRA_STATUS_CODE = "ir.customer.vpn.extra.STATUS_CODE"
        const val EXTRA_STATUS_MESSAGE = "ir.customer.vpn.extra.STATUS_MESSAGE"

        const val STATE_CONNECTING = "connecting"
        const val STATE_DISCONNECTED = "disconnected"
        const val STATE_TUNNEL_ESTABLISHED = "tunnel_established"
        const val STATE_TRAFFIC_VERIFIED = "traffic_verified"
        const val STATE_FAILED = "failed"

        const val STATUS_PERMISSION = "ir.customer.vpn.permission.STATUS_BROADCAST"

        private const val TAG = "MSVPN"
        private const val NOTIFICATION_ID = 1001
        private const val CHANNEL_ID = "vpn_status"
        private const val HEARTBEAT_INTERVAL_MS = 30_000L
        private const val HEARTBEAT_MAX_FAILURES = 3
        private const val SESSION_STOP_TIMEOUT_MS = 5_000L

        @Volatile
        private var libboxInitialized = false
    }

    private val serviceScope = CoroutineScope(
        SupervisorJob() + Dispatchers.IO + CoroutineExceptionHandler { _, error ->
            handleUncaughtServiceError(error)
        },
    )
    private val lock = Any()

    private var generation = 0L
    private var attempt: StartupAttempt? = null
    private var terminalPublished = true
    private var watchdogJob: Job? = null

    @Volatile
    private var commandServer: CommandServer? = null

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null

    @Volatile
    private var tunEstablished = false

    @Volatile
    private var coreToken: Long? = null

    @Volatile
    private var sessionId: String? = null

    @Volatile
    private var apiBaseUrl: String? = null

    @Volatile
    private var apiToken: String? = null

    @Volatile
    private var serverId: Int? = null

    private var heartbeatJob: Job? = null
    private var reachabilityJob: Job? = null
    private var interfaceCallback: ConnectivityManager.NetworkCallback? = null
    private var interfaceListener: InterfaceUpdateListener? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                if (!enterForeground(getString(R.string.vpn_notification_disconnecting))) {
                    return START_NOT_STICKY
                }
                beginDisconnect(publishDisconnected = true)
            }
            ACTION_CONNECT -> {
                if (!enterForeground(getString(R.string.vpn_notification_connecting))) {
                    return START_NOT_STICKY
                }
                beginConnect(intent)
            }
            else -> {
                val status = VpnStatusStore.latest
                if (status?.isTunnelUp == true) {
                    enterForeground(getString(R.string.vpn_notification_established))
                } else {
                    return START_NOT_STICKY
                }
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        beginDisconnect(publishDisconnected = true)
        super.onRevoke()
    }

    override fun onDestroy() {
        watchdogJob?.cancel()
        heartbeatJob?.cancel()
        reachabilityJob?.cancel()
        unregisterDefaultInterfaceMonitor()
        synchronized(lock) {
            generation++
            attempt?.cancel()
            attempt = null
            terminalPublished = true
        }
        abortCore()
        val latest = VpnStatusStore.latest
        if (latest != null && latest.state != VpnConnectionState.DISCONNECTED &&
            latest.state != VpnConnectionState.FAILED
        ) {
            // The tunnel is gone even if the process is torn down without an explicit
            // disconnect; never leave a stale "tunnel up" status in memory.
            publishStatus(STATE_DISCONNECTED, "", getString(R.string.vpn_message_disconnected))
        }
        serviceScope.cancel()
        super.onDestroy()
    }

    // ---------------------------------------------------------------------
    // Connection lifecycle
    // ---------------------------------------------------------------------

    private fun beginConnect(intent: Intent) {
        val config = intent.getStringExtra(EXTRA_CONFIG_JSON).orEmpty()
        val timeoutMs = StartupTimeout.normalize(
            intent.getLongExtra(EXTRA_STARTUP_TIMEOUT_MS, -1L).takeIf { it > 0L },
        )
        apiBaseUrl = intent.getStringExtra(EXTRA_API_BASE_URL)?.takeIf { it.isNotBlank() }
        apiToken = intent.getStringExtra(EXTRA_API_TOKEN)?.takeIf { it.isNotBlank() }
        serverId = intent.getIntExtra(EXTRA_SERVER_ID, 0).takeIf { it > 0 }

        val currentGeneration: Long
        val startedAttempt: StartupAttempt
        synchronized(lock) {
            generation++
            currentGeneration = generation
            startedAttempt = StartupAttempt(currentGeneration, System.currentTimeMillis(), timeoutMs)
            attempt = startedAttempt
            terminalPublished = false
        }
        publishStatus(STATE_CONNECTING, "", getString(R.string.vpn_message_connecting))

        watchdogJob?.cancel()
        watchdogJob = serviceScope.launch {
            delay(timeoutMs)
            val timedOut = synchronized(lock) {
                if (generation == currentGeneration &&
                    attempt === startedAttempt &&
                    startedAttempt.isPending &&
                    startedAttempt.timeout()
                ) {
                    true
                } else {
                    false
                }
            }
            if (timedOut) {
                publishTerminalOnce(currentGeneration, STATE_FAILED, VpnFailureCode.STARTUP_TIMEOUT)
                abortCore()
                stopServiceInstance()
            }
        }

        serviceScope.launch {
            runConnect(currentGeneration, startedAttempt, config)
        }
    }

    private suspend fun runConnect(
        currentGeneration: Long,
        startedAttempt: StartupAttempt,
        config: String,
    ) {
        if (!isAttemptPending(currentGeneration, startedAttempt)) return

        if (VpnService.prepare(this) != null) {
            failStartup(currentGeneration, VpnFailureCode.PERMISSION_DENIED)
            return
        }
        if (config.isBlank()) {
            failStartup(currentGeneration, VpnFailureCode.INVALID_CONFIG)
            return
        }
        if (!ensureLibboxReady()) {
            failStartup(currentGeneration, VpnFailureCode.CORE_START_FAILED)
            return
        }
        if (!validateConfig(config)) {
            failStartup(currentGeneration, VpnFailureCode.INVALID_CONFIG)
            return
        }
        if (!isAttemptPending(currentGeneration, startedAttempt)) return

        val token = CoreGate.processWide.tryAcquire()
        if (token == null) {
            failStartup(currentGeneration, VpnFailureCode.CORE_START_FAILED)
            return
        }
        coreToken = token
        if (!isAttemptPending(currentGeneration, startedAttempt)) {
            abortCore()
            return
        }

        var nativeSucceeded = false
        var failure = VpnFailureCode.CORE_START_FAILED
        var server: CommandServer? = null
        try {
            val created = Libbox.newCommandServer(commandHandler, this)
            server = created
            val abortedEarly = synchronized(lock) {
                if (generation != currentGeneration || !startedAttempt.isPending) {
                    true
                } else {
                    commandServer = created
                    false
                }
            }
            if (abortedEarly) {
                runCatching { created.close() }
                abortCore()
                return
            }
            server.start()
            if (!isAttemptPending(currentGeneration, startedAttempt)) {
                runCatching { server.closeService() }
                abortCore()
                return
            }
            // The second argument is a required *OverrideOptions on the Go side: libbox
            // dereferences it unconditionally, so passing null triggers a nil-pointer
            // panic (SIGABRT) that kills the app process. An empty options object is the
            // documented "no overrides" value.
            server.startOrReloadService(config, OverrideOptions())
            nativeSucceeded = true
            if (!tunEstablished) failure = VpnFailureCode.TUN_ESTABLISH_FAILED
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Throwable) {
            if (FatalErrorPolicy.mustPropagate(error)) throw error
            failure = EngineMessageClassifier.classify(error.message)
                ?: VpnFailureCode.CORE_START_FAILED
            Log.w(TAG, "Core start failed (${error.javaClass.simpleName}): ${VpnFailures.message(failure)}")
        }

        val decision = synchronized(lock) {
            StartupResolution.resolve(
                attempt = startedAttempt,
                isCurrent = attempt === startedAttempt,
                generationCurrent = generation == currentGeneration,
                nativeSucceeded = nativeSucceeded,
                tunEstablished = tunEstablished,
            )
        }

        when (decision) {
            StartupDecision.ADOPT -> {
                watchdogJob?.cancel()
                val announced = publishTunnelStatus(
                    currentGeneration,
                    "",
                    getString(R.string.vpn_message_established_unverified),
                )
                if (announced) {
                    startManagedSession(currentGeneration)
                } else {
                    abortCore()
                }
            }
            StartupDecision.DISCARD_TIMED_OUT -> abortCore()
            StartupDecision.DISCARD_CANCELLED -> abortCore()
            StartupDecision.DISCARD_STALE -> abortCore()
            StartupDecision.DISCARD_FAILED -> {
                failStartup(currentGeneration, failure)
            }
        }
    }

    private fun validateConfig(config: String): Boolean = runCatchingFatal {
        Libbox.checkConfig(config)
        require(Libbox.hasTunInbound(config)) { "missing tun inbound" }
        SingBoxConfigSecurityValidator.requireEncryptedTunnel(config)
        SingBoxConfigSecurityValidator.requireSecureDns(config)
    }.isSuccess

    private fun ensureLibboxReady(): Boolean {
        synchronized(CustomerVpnService::class.java) {
            if (libboxInitialized) return true
            return runCatchingFatal {
                Libbox.setup(SetupOptions().apply {
                    basePath = filesDir.absolutePath
                    workingPath = filesDir.absolutePath
                    tempPath = cacheDir.absolutePath
                    debug = false
                })
                libboxInitialized = true
            }.isSuccess
        }
    }

    private fun startManagedSession(currentGeneration: Long) {
        val baseUrl = apiBaseUrl ?: return
        val token = apiToken ?: return
        reachabilityJob?.cancel()
        reachabilityJob = serviceScope.launch {
            val api = ServerApi(baseUrl, token)
            val session = try {
                api.startSession(serverId)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                // A managed connection without a server-side lease cannot be
                // allowance-enforced, so it fails closed instead of running open.
                Log.w(TAG, "Session start rejected: ${error::class.java.simpleName}")
                failTunnel(currentGeneration, VpnFailureCode.SESSION_UNVERIFIED, api)
                return@launch
            }
            if (!isTunnelLive(currentGeneration)) {
                withTimeoutOrNull(SESSION_STOP_TIMEOUT_MS) {
                    runCatching { api.stopSession(session.sessionId) }
                }
                return@launch
            }
            sessionId = session.sessionId
            heartbeatJob?.cancel()
            heartbeatJob = serviceScope.launch { heartbeatLoop(currentGeneration, api, session.sessionId) }

            val reachable = api.probeReachability()
            publishTunnelStatus(
                currentGeneration,
                if (reachable) VpnStatusMapper.WIRE_API_REACHABLE else VpnStatusMapper.WIRE_API_UNREACHABLE,
                if (reachable) {
                    getString(R.string.vpn_message_api_reachable)
                } else {
                    getString(R.string.vpn_message_api_unreachable)
                },
            )
        }
    }

    private suspend fun heartbeatLoop(
        currentGeneration: Long,
        api: ServerApi,
        id: String,
    ) {
        var consecutiveFailures = 0
        while (serviceScope.isActive && isTunnelLive(currentGeneration)) {
            delay(HEARTBEAT_INTERVAL_MS)
            if (!isTunnelLive(currentGeneration)) return
            try {
                val status = api.heartbeat(id)
                if (!status.active) {
                    failTunnel(currentGeneration, VpnFailureCode.SESSION_UNVERIFIED, api)
                    return
                }
                consecutiveFailures = 0
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: ApiHttpException) {
                failTunnel(currentGeneration, VpnFailureCode.SESSION_UNVERIFIED, api)
                return
            } catch (error: Exception) {
                consecutiveFailures++
                if (consecutiveFailures >= HEARTBEAT_MAX_FAILURES) {
                    failTunnel(currentGeneration, VpnFailureCode.NETWORK_UNAVAILABLE, api)
                    return
                }
            }
        }
    }

    private suspend fun failTunnel(
        currentGeneration: Long,
        code: VpnFailureCode,
        api: ServerApi,
    ) {
        if (!isAttemptPendingForFailure(currentGeneration)) return
        publishTerminalOnce(currentGeneration, STATE_FAILED, code)
        val id = sessionId
        sessionId = null
        if (id != null) {
            withTimeoutOrNull(SESSION_STOP_TIMEOUT_MS) {
                runCatching { api.stopSession(id) }
            }
        }
        abortCore()
        stopServiceInstance()
    }

    private fun beginDisconnect(publishDisconnected: Boolean) {
        synchronized(lock) {
            generation++
            attempt?.cancel()
            attempt = null
            terminalPublished = true
        }
        watchdogJob?.cancel()
        heartbeatJob?.cancel()
        reachabilityJob?.cancel()

        serviceScope.launch {
            val id = sessionId
            sessionId = null
            val baseUrl = apiBaseUrl
            val token = apiToken
            if (id != null && baseUrl != null && token != null) {
                withTimeoutOrNull(SESSION_STOP_TIMEOUT_MS) {
                    runCatching { ServerApi(baseUrl, token).stopSession(id) }
                }
            }
            abortCore()
            if (publishDisconnected) {
                publishStatus(STATE_DISCONNECTED, "", getString(R.string.vpn_message_disconnected))
            }
            stopServiceInstance()
        }
    }

    private fun failStartup(currentGeneration: Long, code: VpnFailureCode) {
        if (!publishTerminalOnce(currentGeneration, STATE_FAILED, code)) return
        abortCore()
        stopServiceInstance()
    }

    private fun publishTerminalOnce(
        currentGeneration: Long,
        state: String,
        code: VpnFailureCode,
    ): Boolean = synchronized(lock) {
        if (currentGeneration != generation || terminalPublished) {
            false
        } else {
            terminalPublished = true
            publishStatus(state, code.state, VpnFailures.message(code))
            true
        }
    }

    /**
     * Publishes a tunnel-established update only while this generation still owns a
     * live TUN. Disconnect/revoke increments the generation first, so a late probe or
     * adopt result can never overwrite a newer disconnected state.
     */
    private fun publishTunnelStatus(
        currentGeneration: Long,
        code: String,
        message: String,
    ): Boolean = synchronized(lock) {
        if (currentGeneration != generation || !tunEstablished || terminalPublished) {
            false
        } else {
            publishStatus(STATE_TUNNEL_ESTABLISHED, code, message)
            true
        }
    }

    private fun isAttemptPending(
        currentGeneration: Long,
        startedAttempt: StartupAttempt,
    ): Boolean = synchronized(lock) {
        generation == currentGeneration && attempt === startedAttempt && startedAttempt.isPending
    }

    private fun isAttemptPendingForFailure(currentGeneration: Long): Boolean = synchronized(lock) {
        currentGeneration == generation && !terminalPublished
    }

    private fun isTunnelLive(currentGeneration: Long): Boolean =
        synchronized(lock) { currentGeneration == generation && tunEstablished && !terminalPublished }

    /**
     * Closes the native core and the TUN exactly once. Safe to call from the watchdog,
     * the disconnect path, and a late-returning start thread.
     */
    private fun abortCore() {
        val server: CommandServer?
        val fd: ParcelFileDescriptor?
        val token: Long?
        synchronized(lock) {
            server = commandServer
            commandServer = null
            fd = tunInterface
            tunInterface = null
            tunEstablished = false
            token = coreToken
            coreToken = null
        }
        runCatching { server?.closeService() }
        runCatching { server?.close() }
        runCatching { fd?.close() }
        token?.let { CoreGate.processWide.release(it) }
    }

    /**
     * Safety net for any throwable that escapes a [serviceScope] coroutine. The service
     * shares the app process, so an uncaught failure here would otherwise reach the
     * process-wide handler and terminate the UI. It fails the tunnel closed instead.
     */
    private fun handleUncaughtServiceError(error: Throwable) {
        if (error is CancellationException) return
        Log.e(
            TAG,
            "Uncaught VPN service error (${error.javaClass.name}): ${VpnFailures.sanitize(error.message)}",
        )
        runCatching {
            val currentGeneration = synchronized(lock) { generation }
            synchronized(lock) {
                attempt?.cancel()
                attempt = null
            }
            publishTerminalOnce(currentGeneration, STATE_FAILED, VpnFailureCode.CORE_START_FAILED)
        }
        runCatching { stopServiceInstance() }
    }

    private fun stopServiceInstance() {
        abortCore()
        serviceScope.launch {
            runCatching {
                withContext(Dispatchers.Main) {
                    ServiceCompat.stopForeground(this@CustomerVpnService, ServiceCompat.STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }
    }

    // ---------------------------------------------------------------------
    // Status publication
    // ---------------------------------------------------------------------

    private fun publishStatus(state: String, code: String, message: String) {
        val guarded = VpnStatusGuard.publishableState(
            state = state,
            code = code,
            deviceEgressVerified = false,
        )
        val status = VpnStatusMapper.fromBroadcast(guarded, code, message)
        VpnStatusStore.publish(status)
        updateNotification(status)
        val intent = Intent(ACTION_STATUS)
            .setPackage(packageName)
            .putExtra(EXTRA_STATUS_STATE, guarded)
            .putExtra(EXTRA_STATUS_CODE, code)
            .putExtra(EXTRA_STATUS_MESSAGE, status.message)
        sendBroadcast(intent, STATUS_PERMISSION)
    }

    // ---------------------------------------------------------------------
    // Foreground notification
    // ---------------------------------------------------------------------

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.vpn_notification_channel),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun enterForeground(text: String): Boolean = try {
        ServiceCompat.startForeground(
            this,
            NOTIFICATION_ID,
            buildNotification(text),
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            } else {
                0
            },
        )
        true
    } catch (error: Exception) {
        Log.e(TAG, "Foreground service start rejected", error)
        runCatching { stopSelf() }
        false
    }

    private fun buildNotification(text: String): android.app.Notification {
        val contentIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_vpn)
            .setContentTitle(getString(R.string.vpn_notification_title))
            .setContentText(text)
            .setContentIntent(contentIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun updateNotification(status: VpnStatus) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val text = when (status.state) {
            VpnConnectionState.CONNECTING -> getString(R.string.vpn_notification_connecting)
            VpnConnectionState.TUNNEL_ESTABLISHED,
            VpnConnectionState.TRAFFIC_VERIFIED,
            -> getString(R.string.vpn_notification_established)
            VpnConnectionState.FAILED -> getString(R.string.vpn_notification_failed)
            VpnConnectionState.DISCONNECTED -> getString(R.string.vpn_notification_disconnected)
        }
        runCatching {
            getSystemService(NotificationManager::class.java)
                ?.notify(NOTIFICATION_ID, buildNotification(text))
        }
    }

    // ---------------------------------------------------------------------
    // PlatformInterface
    // ---------------------------------------------------------------------

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    override fun autoDetectInterfaceControl(fd: Int) {
        // Outbound sockets must bypass the TUN or sing-box would loop into itself.
        protect(fd)
    }

    override fun openTun(options: TunOptions): Int {
        val currentAttempt = synchronized(lock) { attempt }
        if (currentAttempt == null || !currentAttempt.isPending) {
            throw IllegalStateException("VPN start aborted before TUN creation")
        }
        if (VpnService.prepare(this) != null) {
            throw IllegalStateException("Android VPN consent is missing")
        }

        val builder = Builder()
            .setSession("MS VPN")
            .setMtu(TunMtuPolicy.resolve(options.mtu))
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }
        for (address in options.inet4Address.toRoutePrefixes()) {
            builder.addAddress(address.address(), address.prefix())
        }
        for (address in options.inet6Address.toRoutePrefixes()) {
            builder.addAddress(address.address(), address.prefix())
        }
        if (options.autoRoute) {
            if (options.dnsMode?.value != Libbox.DNSModeDisabled) {
                for (dnsServer in options.dnsServerAddress.toStrings()) {
                    builder.addDnsServer(dnsServer)
                }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val inet4RouteAddress = options.inet4RouteAddress.toRoutePrefixes()
                val inet6RouteAddress = options.inet6RouteAddress.toRoutePrefixes()
                if (inet4RouteAddress.isNotEmpty()) {
                    for (address in inet4RouteAddress) {
                        builder.addRoute(address.toIpPrefix())
                    }
                } else if (options.inet4Address.toRoutePrefixes().isNotEmpty()) {
                    builder.addRoute("0.0.0.0", 0)
                }
                if (inet6RouteAddress.isNotEmpty()) {
                    for (address in inet6RouteAddress) {
                        builder.addRoute(address.toIpPrefix())
                    }
                } else if (options.inet6Address.toRoutePrefixes().isNotEmpty()) {
                    builder.addRoute("::", 0)
                }
                for (address in options.inet4RouteExcludeAddress.toRoutePrefixes()) {
                    builder.excludeRoute(address.toIpPrefix())
                }
                for (address in options.inet6RouteExcludeAddress.toRoutePrefixes()) {
                    builder.excludeRoute(address.toIpPrefix())
                }
            } else {
                for (address in options.inet4RouteRange.toRoutePrefixes()) {
                    builder.addRoute(address.address(), address.prefix())
                }
                for (address in options.inet6RouteRange.toRoutePrefixes()) {
                    builder.addRoute(address.address(), address.prefix())
                }
            }
            for (packageName in options.includePackage.toStrings()) {
                runCatching { builder.addAllowedApplication(packageName) }
            }
            for (packageName in options.excludePackage.toStrings()) {
                runCatching { builder.addDisallowedApplication(packageName) }
            }
        }

        val pfd = builder.establish()
            ?: throw IllegalStateException("Android refused to create the TUN interface")

        synchronized(lock) {
            if (attempt !== currentAttempt || !currentAttempt.isPending || tunInterface != null) {
                runCatching { pfd.close() }
                throw IllegalStateException("VPN start aborted during TUN creation")
            }
            tunInterface = pfd
            tunEstablished = true
        }
        return pfd.fd
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private fun RoutePrefix.toIpPrefix(): android.net.IpPrefix =
        android.net.IpPrefix(java.net.InetAddress.getByName(address()), prefix())

    override fun getInterfaces(): NetworkInterfaceIterator {
        val connectivity = getSystemService(ConnectivityManager::class.java)
        val interfaces = ArrayList<io.nekohasekai.libbox.NetworkInterface>()
        if (connectivity != null) {
            val javaInterfaces = runCatching {
                Collections.list(JavaNetworkInterface.getNetworkInterfaces())
            }.getOrDefault(emptyList<JavaNetworkInterface>())
            for (network in connectivity.allNetworks) {
                val link = connectivity.getLinkProperties(network) ?: continue
                val capabilities = connectivity.getNetworkCapabilities(network) ?: continue
                val name = link.interfaceName ?: continue
                val javaInterface = javaInterfaces.firstOrNull { it.name == name } ?: continue
                val item = io.nekohasekai.libbox.NetworkInterface()
                item.index = javaInterface.index
                item.mtu = runCatching { javaInterface.mtu }.getOrDefault(0)
                item.name = name
                item.addresses = StringListIterator(
                    javaInterface.interfaceAddresses.mapNotNull { entry ->
                        // libbox parses these with netip.MustParsePrefix, which panics on an
                        // IPv6 zone id (for example "fe80::1%wlan0/64"). Strip the scope.
                        entry.address?.hostAddress?.let {
                            InterfaceAddressFormat.cidr(it, entry.networkPrefixLength.toInt())
                        }
                    },
                )
                if (capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                    item.flags = OsConstants.IFF_UP or OsConstants.IFF_RUNNING
                }
                item.type = when {
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ->
                        Libbox.InterfaceTypeWIFI
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ->
                        Libbox.InterfaceTypeCellular
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ->
                        Libbox.InterfaceTypeEthernet
                    else -> Libbox.InterfaceTypeOther
                }
                item.dnsServer = StringListIterator(
                    link.dnsServers.mapNotNull { it.hostAddress?.let(InterfaceAddressFormat::stripZone) },
                )
                item.gateway = StringListIterator(
                    link.routes
                        .filter { it.destination.prefixLength == 0 }
                        .mapNotNull { it.gateway?.hostAddress?.let(InterfaceAddressFormat::stripZone) },
                )
                item.metered = !capabilities.hasCapability(
                    NetworkCapabilities.NET_CAPABILITY_NOT_METERED,
                )
                interfaces.add(item)
            }
        }
        return object : NetworkInterfaceIterator {
            private val iterator = interfaces.iterator()

            override fun hasNext(): Boolean = iterator.hasNext()

            override fun next(): io.nekohasekai.libbox.NetworkInterface = iterator.next()
        }
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener?) {
        if (listener == null) return
        val connectivity = getSystemService(ConnectivityManager::class.java) ?: return
        unregisterDefaultInterfaceMonitor()
        interfaceListener = listener
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = report(network)

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities,
            ) = report(network)

            private fun report(network: Network) {
                val name = connectivity.getLinkProperties(network)?.interfaceName ?: return
                val index = runCatching {
                    JavaNetworkInterface.getByName(name)?.index ?: 0
                }.getOrDefault(0)
                val capabilities = connectivity.getNetworkCapabilities(network)
                val expensive = capabilities?.hasCapability(
                    NetworkCapabilities.NET_CAPABILITY_NOT_METERED,
                )?.not() ?: false
                runCatching {
                    listener.updateDefaultInterface(name, index, expensive, false)
                }
            }
        }
        interfaceCallback = callback
        runCatching { connectivity.registerDefaultNetworkCallback(callback) }
            .onFailure {
                interfaceCallback = null
                Log.w(TAG, "Default interface monitor unavailable")
            }
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener?) {
        unregisterDefaultInterfaceMonitor()
    }

    private fun unregisterDefaultInterfaceMonitor() {
        val callback = interfaceCallback ?: return
        interfaceCallback = null
        interfaceListener = null
        runCatching {
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(callback)
        }
    }

    override fun findConnectionOwner(
        ipProtocol: Int,
        sourceAddress: String,
        sourcePort: Int,
        destinationAddress: String,
        destinationPort: Int,
    ): ConnectionOwner {
        val connectivity = getSystemService(ConnectivityManager::class.java)
        val uid = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && connectivity != null) {
            connectivity.getConnectionOwnerUid(
                ipProtocol,
                InetSocketAddress(sourceAddress, sourcePort),
                InetSocketAddress(destinationAddress, destinationPort),
            )
        } else {
            Libbox.findConnectionOwner(
                ipProtocol,
                sourceAddress,
                sourcePort,
                destinationAddress,
                destinationPort,
            ).userId
        }
        if (uid == Process.INVALID_UID) {
            throw IllegalStateException("Connection owner not found")
        }
        val packages = packageManager.getPackagesForUid(uid)?.toList().orEmpty()
        return ConnectionOwner().apply {
            userId = uid
            userName = packages.firstOrNull().orEmpty()
            processPath = ""
            setAndroidPackageNames(StringListIterator(packages))
        }
    }

    override fun localDNSTransport(): LocalDNSTransport? = null

    override fun readWIFIState(): WIFIState? = null

    override fun lookupUser(username: String): PlatformUser? = null

    override fun lookupSFTPServer(): String? = null

    override fun readSystemSSHHostKey(): String {
        throw UnsupportedOperationException("SSH host key access is not supported")
    }

    override fun tailscaleHostname(): String = ""

    override fun openShellSession(
        user: PlatformUser?,
        command: String?,
        args: StringIterator?,
        term: String?,
        columns: Int,
        rows: Int,
    ): ShellSession {
        throw UnsupportedOperationException("Shell sessions are not supported")
    }

    override fun createBridge(options: BridgeOptions?): BridgeSession {
        throw UnsupportedOperationException("Bridge mode is not supported")
    }

    override fun checkPlatformShell() {
        throw UnsupportedOperationException("Platform shell is not supported")
    }

    override fun usePlatformShell(): Boolean = false

    override fun usePlatformBridge(): Boolean = false

    override fun underNetworkExtension(): Boolean = false

    override fun includeAllNetworks(): Boolean = false

    override fun registerMyInterface(name: String) = Unit

    override fun clearDNSCache() = Unit

    override fun startNeighborMonitor(listener: NeighborUpdateListener?) = Unit

    override fun closeNeighborMonitor(listener: NeighborUpdateListener?) = Unit

    override fun sendNotification(notification: Notification) = Unit

    override fun cancelNotification(identifier: String, typeID: Int) = Unit

    // ---------------------------------------------------------------------
    // CommandServerHandler
    // ---------------------------------------------------------------------

    private val commandHandler = object : CommandServerHandler {
        override fun connectSSHAgent(): Int {
            throw UnsupportedOperationException("SSH agent is not supported")
        }

        override fun getSystemProxyStatus(): SystemProxyStatus =
            SystemProxyStatus().apply {
                available = false
                enabled = false
            }

        override fun serviceReload() = Unit

        override fun serviceStop() {
            beginDisconnect(publishDisconnected = true)
        }

        override fun setSystemProxyEnabled(enabled: Boolean) = Unit

        override fun triggerNativeCrash() = Unit

        override fun writeDebugMessage(message: String) {
            val classified = EngineMessageClassifier.classify(message) ?: return
            val currentGeneration = synchronized(lock) {
                if (tunEstablished && !terminalPublished) generation else -1L
            }
            if (currentGeneration >= 0) {
                publishTunnelStatus(
                    currentGeneration,
                    classified.state,
                    VpnFailures.message(classified),
                )
            }
        }
    }

    private fun RoutePrefixIterator?.toRoutePrefixes(): List<RoutePrefix> {
        if (this == null) return emptyList()
        val result = ArrayList<RoutePrefix>()
        while (hasNext()) result.add(next())
        return result
    }

    private fun StringIterator?.toStrings(): List<String> {
        if (this == null) return emptyList()
        val result = ArrayList<String>()
        while (hasNext()) result.add(next())
        return result
    }

    private class StringListIterator(values: List<String>) : StringIterator {
        private val snapshot = values.toList()
        private val iterator = snapshot.iterator()

        override fun hasNext(): Boolean = iterator.hasNext()

        override fun len(): Int = snapshot.size

        override fun next(): String = iterator.next()
    }
}
