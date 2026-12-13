package ir.customer.vpn.tunnel

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class ServiceStatus(val state: String, val message: String)

/**
 * Process-wide connection state shared by the VPN service and the UI. The
 * service is the single writer; the activity reads the latest value when it is
 * (re)created so a reopened screen reflects the real tunnel state instead of
 * resetting to "idle".
 */
internal object ConnectionStateStore {
    private val _state = MutableStateFlow(ServiceStatus("idle", ""))
    val state: StateFlow<ServiceStatus> = _state.asStateFlow()

    fun current(): ServiceStatus = _state.value

    fun publish(state: String, message: String) {
        _state.value = ServiceStatus(state, message)
    }
}
