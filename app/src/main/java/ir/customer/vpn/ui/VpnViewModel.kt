package ir.customer.vpn.ui

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import ir.customer.vpn.BuildConfig
import ir.customer.vpn.api.AccountStatus
import ir.customer.vpn.api.ApiHttpException
import ir.customer.vpn.api.ServerApi
import ir.customer.vpn.api.VpnServer
import ir.customer.vpn.config.SubscriptionContent
import ir.customer.vpn.config.SubscriptionConverter
import ir.customer.vpn.config.SubscriptionFetcher
import ir.customer.vpn.config.SubscriptionParser
import ir.customer.vpn.tunnel.VpnConnectionState
import ir.customer.vpn.tunnel.VpnStatus
import ir.customer.vpn.tunnel.VpnStatusMapper
import ir.customer.vpn.tunnel.VpnStatusStore
import kotlinx.coroutines.launch

/**
 * In-memory UI state for one Activity. Credentials are intentionally never
 * written to disk or saved-instance state; the ViewModel only survives
 * configuration changes.
 */
data class PendingConnection(
    val config: String,
    val apiBaseUrl: String?,
    val apiToken: String?,
    val serverId: Int?,
)

class VpnViewModel : ViewModel() {
    private var pendingConnection: PendingConnection? = null

    var apiBaseUrl by mutableStateOf("")
        private set
    var apiToken by mutableStateOf("")
        private set

    var servers by mutableStateOf<List<VpnServer>>(emptyList())
        private set
    var selectedServer by mutableStateOf<VpnServer?>(null)
        private set
    var accountStatus by mutableStateOf<AccountStatus?>(null)
        private set
    var networkAvailable by mutableStateOf(true)
        private set

    var connectionStatus by mutableStateOf(VpnStatusStore.latest ?: VpnStatus(VpnConnectionState.DISCONNECTED))
        private set
    var message by mutableStateOf("")
        private set
    var busy by mutableStateOf(false)
        private set
    var accountBusy by mutableStateOf(false)
        private set
    var disconnecting by mutableStateOf(false)
        private set

    var conversionUrl by mutableStateOf("")
        private set
    var convertedConfig by mutableStateOf("")
        private set
    var conversionMessage by mutableStateOf("")
        private set
    var conversionBusy by mutableStateOf(false)
        private set

    val hasCredentials: Boolean
        get() = apiBaseUrl.isNotBlank() && apiToken.isNotBlank()

    val tunnelActive: Boolean
        get() = connectionStatus.state in setOf(
            VpnConnectionState.CONNECTING,
            VpnConnectionState.TUNNEL_ESTABLISHED,
            VpnConnectionState.TRAFFIC_VERIFIED,
        )

    fun updateConversionUrl(value: String) {
        conversionUrl = value
    }

    fun stageConnection(config: String, apiBaseUrl: String?, apiToken: String?, serverId: Int?) {
        pendingConnection = PendingConnection(config, apiBaseUrl, apiToken, serverId)
    }

    fun takePendingConnection(): PendingConnection? {
        val pending = pendingConnection
        pendingConnection = null
        return pending
    }

    fun clearPendingConnection() {
        pendingConnection = null
    }

    fun applyCredentials(baseUrl: String, token: String): Boolean {
        val normalized = runCatching { ServerApi.validateBaseUrl(baseUrl) }.getOrElse {
            message = "آدرس API باید یک نشانی معتبر HTTPS و بدون اطلاعات ورود باشد."
            return false
        }
        if (token.isBlank()) {
            message = "توکن دسترسی را وارد کن."
            return false
        }
        apiBaseUrl = normalized
        apiToken = token.trim()
        message = "اطلاعات حساب در حافظه برنامه ثبت شد."
        return true
    }

    fun refreshAll() {
        if (!hasCredentials) {
            message = "ابتدا آدرس HTTPS و توکن حساب را تنظیم کن."
            return
        }
        refreshServers()
        refreshAccountStatus()
    }

    fun refreshServers() {
        if (!hasCredentials) {
            message = "ابتدا آدرس HTTPS و توکن حساب را تنظیم کن."
            return
        }
        viewModelScope.launch {
            busy = true
            try {
                val loaded = api().listServers()
                servers = loaded
                selectedServer = selectedServer?.let { current ->
                    loaded.firstOrNull { it.id == current.id }
                }
                message = if (loaded.isEmpty()) {
                    "سرور فعالی از پنل دریافت نشد."
                } else {
                    "فهرست ${loaded.size} سرور از پنل دریافت شد."
                }
            } catch (error: Exception) {
                message = userFacing(error)
            } finally {
                busy = false
            }
        }
    }

    fun refreshAccountStatus() {
        if (!hasCredentials) {
            message = "ابتدا آدرس HTTPS و توکن حساب را تنظیم کن."
            return
        }
        viewModelScope.launch {
            accountBusy = true
            try {
                accountStatus = api().fetchAccountStatus()
                message = "وضعیت حساب از سرور بروزرسانی شد."
            } catch (error: Exception) {
                message = userFacing(error)
            } finally {
                accountBusy = false
            }
        }
    }

    fun selectServer(server: VpnServer) {
        selectedServer = server
        message = "سرور ${server.name} انتخاب شد."
    }

    fun connectServer(server: VpnServer, onConfigReady: (String, String, String, Int) -> Unit) {
        if (busy || tunnelActive) return
        if (!hasCredentials) {
            message = "ابتدا آدرس HTTPS و توکن حساب را تنظیم کن."
            return
        }
        viewModelScope.launch {
            busy = true
            try {
                val config = api().fetchConfig(server.id)
                selectedServer = server
                message = "پیکربندی ${server.name} دریافت شد؛ در حال درخواست مجوز VPN."
                onConfigReady(config, apiBaseUrl, apiToken, server.id)
            } catch (error: Exception) {
                message = userFacing(error)
            } finally {
                busy = false
            }
        }
    }

    fun connectManualConfig(config: String, onConfigReady: (String, String?, String?, Int?) -> Unit) {
        if (config.isBlank() || tunnelActive) return
        selectedServer = null
        message = "درخواست اتصال با پیکربندی دستی ارسال شد."
        onConfigReady(config, null, null, null)
    }

    fun onNetworkChanged(available: Boolean) {
        if (networkAvailable == available) return
        networkAvailable = available
        if (!connectionStatus.isTunnelUp) return
        message = if (available) {
            "شبکه بازگشت؛ هسته در حال بازیابی مسیر است."
        } else {
            "شبکه فیزیکی قطع شد؛ تونل موقتاً در دسترس نیست."
        }
    }

    fun onServiceStatus(state: String, code: String, serviceMessage: String) {
        val status = VpnStatusMapper.fromBroadcast(state, code, serviceMessage)
        connectionStatus = status
        disconnecting = false
        if (status.state == VpnConnectionState.DISCONNECTED ||
            status.state == VpnConnectionState.FAILED
        ) {
            busy = false
        }
        if (status.message.isNotBlank()) {
            message = status.message
        } else if (serviceMessage.isNotBlank()) {
            message = serviceMessage
        }
    }

    fun beginDisconnect() {
        disconnecting = true
        message = "درخواست قطع اتصال ارسال شد."
    }

    fun convertSubscription() {
        if (!BuildConfig.DEBUG) return
        val url = conversionUrl.trim()
        if (!url.startsWith("https://", ignoreCase = true)) {
            conversionMessage = "لینک اشتراک باید HTTPS باشد."
            return
        }
        viewModelScope.launch {
            conversionBusy = true
            convertedConfig = ""
            conversionMessage = ""
            try {
                val payload = SubscriptionFetcher().fetch(url)
                convertedConfig = when (val parsed = SubscriptionParser.parse(payload)) {
                    is SubscriptionContent.SingBoxJson -> parsed.rawJson
                    is SubscriptionContent.ShareLinks ->
                        SubscriptionConverter.toSingBoxConfig(parsed.servers)
                    is SubscriptionContent.Unsupported -> throw IllegalArgumentException(parsed.reason)
                }
                conversionUrl = ""
                conversionMessage = "تبدیل انجام شد. پیکربندی فقط در حافظه این صفحه نگهداری می‌شود."
            } catch (error: Exception) {
                conversionMessage = userFacing(error)
            } finally {
                conversionBusy = false
            }
        }
    }

    fun clearConvertedConfig() {
        convertedConfig = ""
        conversionMessage = ""
    }

    private fun api(): ServerApi = ServerApi(apiBaseUrl, apiToken)

    private fun userFacing(error: Throwable): String = when (error) {
        is ApiHttpException -> when (error.statusCode) {
            401 -> "توکن حساب معتبر نیست یا منقضی شده است."
            403 -> "این حساب مجاز به دریافت این مورد نیست؛ اشتراک یا سرور را بررسی کن."
            404 -> "سرور یا نشست مورد نظر پیدا نشد."
            409 -> "یک نشست فعال دیگر برای این حساب وجود دارد."
            422 -> "درخواست یا پیکربندی توسط سرور رد شد."
            429 -> "تعداد درخواست‌ها زیاد است؛ کمی بعد دوباره تلاش کن."
            in 500..599 -> "سرور موقتاً در دسترس نیست."
            else -> "درخواست به سرور ناموفق بود (HTTP ${error.statusCode})."
        }
        is IllegalArgumentException -> error.message
            ?.takeIf { it.isNotBlank() }
            ?: "ورودی یا پیکربندی معتبر نیست."
        else -> "ارتباط با سرور برقرار نشد؛ شبکه و آدرس API را بررسی کن."
    }
}
