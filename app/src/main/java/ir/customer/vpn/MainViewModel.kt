package ir.customer.vpn

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import ir.customer.vpn.api.ServerApi
import ir.customer.vpn.api.VpnServer
import ir.customer.vpn.config.SubscriptionContent
import ir.customer.vpn.config.SubscriptionConverter
import ir.customer.vpn.config.SubscriptionFetcher
import ir.customer.vpn.config.SubscriptionParser
import ir.customer.vpn.tunnel.ConnectionStateStore
import ir.customer.vpn.tunnel.ServiceStatus
import ir.customer.vpn.tunnel.VpnRuntimeState
import ir.customer.vpn.ui.UserFacingError
import kotlinx.coroutines.launch

data class PendingConnect(
    val config: String,
    val apiBaseUrl: String?,
    val apiToken: String?
)

/**
 * Holds screen and pending-connect state across configuration changes.
 *
 * The API bearer token, the pending VPN configuration and the converted debug
 * configuration are deliberately kept in memory only. They are never written to
 * [SavedStateHandle], so process recreation cannot persist credentials or a
 * customer config to disk. The non-secret API base URL may be restored.
 */
class MainViewModel(private val savedState: SavedStateHandle) : ViewModel() {
    var apiBaseUrl by mutableStateOf(savedState.get<String>(KEY_API_BASE).orEmpty())
        private set
    var apiToken by mutableStateOf("")
        private set
    var apiServers by mutableStateOf<List<VpnServer>>(emptyList())
        private set
    var selectedServerId by mutableStateOf<Int?>(null)
        private set
    var message by mutableStateOf(DEFAULT_MESSAGE)
        private set
    var connectionState by mutableStateOf(ConnectionStateStore.current().state)
        private set
    var busy by mutableStateOf(false)
        private set
    var conversionMessage by mutableStateOf("")
        private set
    var convertedConfig by mutableStateOf("")
        private set

    private var pendingConnect: PendingConnect? = null

    init {
        // Earlier builds persisted the bearer token and pending config here.
        // Purge those legacy keys so an upgraded process cannot keep them.
        savedState.remove<String>(LEGACY_KEY_API_TOKEN)
        savedState.remove<String>(LEGACY_KEY_PENDING_CONFIG)
        savedState.remove<String>(LEGACY_KEY_PENDING_BASE)
        savedState.remove<String>(LEGACY_KEY_PENDING_TOKEN)
    }

    val selectedServer: VpnServer?
        get() = apiServers.firstOrNull { it.id == selectedServerId }

    fun updateApiBaseUrl(value: String) {
        apiBaseUrl = value
        savedState[KEY_API_BASE] = value
        clearCatalogue()
    }

    fun updateApiToken(value: String) {
        // In-memory only: do not add this value to savedState.
        apiToken = value
        clearCatalogue()
    }

    fun updateServers(value: List<VpnServer>) {
        apiServers = value
        if (selectedServerId == null || value.none { it.id == selectedServerId }) {
            selectedServerId = value.firstOrNull()?.id
        }
    }

    fun selectServer(id: Int?) {
        if (id != null && apiServers.any { it.id == id }) selectedServerId = id
    }

    fun clearCatalogue() {
        apiServers = emptyList()
        selectedServerId = null
    }

    fun updateBusy(value: Boolean) {
        busy = value
    }

    fun updateMessage(value: String) {
        message = value
    }

    fun updateConnectionState(value: String) {
        connectionState = value
    }

    fun refreshServers() {
        if (busy) return
        if (apiBaseUrl.isBlank() || apiToken.isBlank()) {
            message = "برای دریافت سرورها، آدرس API و توکن دسترسی را وارد کن."
            return
        }
        viewModelScope.launch {
            updateBusy(true)
            try {
                val servers = ServerApi(apiBaseUrl, apiToken).listServers()
                updateServers(servers)
                updateMessage(
                    if (servers.isEmpty()) "هیچ سروری در پنل منتشر نشده است."
                    else "تعداد ${servers.size} سرور از پنل دریافت شد."
                )
            } catch (error: Exception) {
                updateMessage(UserFacingError.forServerList(error))
            } finally {
                updateBusy(false)
            }
        }
    }

    fun connectToServer(server: VpnServer, onReady: (String, String?, String?) -> Unit) {
        if (busy) return
        viewModelScope.launch {
            updateBusy(true)
            try {
                val config = ServerApi(apiBaseUrl, apiToken).fetchConfig(server.id)
                updateMessage("پیکربندی دریافت شد؛ در حال درخواست مجوز VPN.")
                onReady(config, apiBaseUrl, apiToken)
            } catch (error: Exception) {
                updateMessage(UserFacingError.forConfigFetch(error))
            } finally {
                updateBusy(false)
            }
        }
    }

    fun convertSubscription(subscriptionUrl: String) {
        if (busy) return
        viewModelScope.launch {
            updateBusy(true)
            convertedConfig = ""
            conversionMessage = ""
            try {
                val payload = SubscriptionFetcher().fetch(subscriptionUrl.trim())
                val parsed = SubscriptionParser.parse(payload)
                convertedConfig = when (parsed) {
                    is SubscriptionContent.SingBoxJson -> parsed.rawJson
                    is SubscriptionContent.ShareLinks ->
                        SubscriptionConverter.toSingBoxConfig(parsed.servers)
                    is SubscriptionContent.Unsupported -> throw IllegalArgumentException(parsed.reason)
                }
                conversionMessage =
                    "تبدیل انجام شد. JSON را کپی کن و فقط از پنل مدیر برای ثبت سرور آزمایشی استفاده کن."
            } catch (error: Exception) {
                conversionMessage = UserFacingError.forSubscription(error)
            } finally {
                updateBusy(false)
            }
        }
    }

    fun clearConvertedConfig() {
        convertedConfig = ""
        conversionMessage = ""
    }

    fun rememberPending(config: String, apiBaseUrl: String?, apiToken: String?) {
        pendingConnect = PendingConnect(config, apiBaseUrl, apiToken)
    }

    fun currentPending(): PendingConnect? =
        pendingConnect?.takeIf { it.config.isNotBlank() }

    fun clearPending() {
        pendingConnect = null
    }

    fun onStatus(status: ServiceStatus) {
        connectionState = status.state
        message = status.message.ifBlank { status.state }
    }

    fun reconcilePlatform(vpnActive: Boolean) {
        onStatus(VpnRuntimeState.reconcile(ServiceStatus(connectionState, message), vpnActive))
    }

    private companion object {
        const val KEY_API_BASE = "api_base_url"
        const val LEGACY_KEY_API_TOKEN = "api_token"
        const val LEGACY_KEY_PENDING_CONFIG = "pending_config"
        const val LEGACY_KEY_PENDING_BASE = "pending_api_base_url"
        const val LEGACY_KEY_PENDING_TOKEN = "pending_api_token"
        const val DEFAULT_MESSAGE =
            "برای شروع، به سرویس متصل شو و فهرست سرورهای مجاز را دریافت کن."
    }
}
