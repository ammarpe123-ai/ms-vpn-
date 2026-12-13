package ir.customer.vpn.ui

enum class ConnectionTone {
    IDLE,
    WORKING,
    CONNECTED,
    FAILED
}

data class ConnectionPresentation(
    val title: String,
    val subtitle: String,
    val stateLabel: String,
    val tone: ConnectionTone,
    val isWorking: Boolean,
    val isConnected: Boolean,
    val canDisconnect: Boolean,
    val primaryActionLabel: String
)

object ConnectionPresentationMapper {
    fun map(state: String, message: String): ConnectionPresentation {
        val detail = message.ifBlank { "وضعیت اتصال آماده است." }
        return when (state) {
            "connecting" -> ConnectionPresentation(
                title = "در حال اتصال",
                subtitle = detail,
                stateLabel = "در حال راه‌اندازی",
                tone = ConnectionTone.WORKING,
                isWorking = true,
                isConnected = false,
                canDisconnect = true,
                primaryActionLabel = "لغو اتصال"
            )
            "started" -> ConnectionPresentation(
                title = "اتصال برقرار است",
                subtitle = detail,
                stateLabel = "متصل",
                tone = ConnectionTone.CONNECTED,
                isWorking = false,
                isConnected = true,
                canDisconnect = true,
                primaryActionLabel = "قطع اتصال"
            )
            "disconnecting" -> ConnectionPresentation(
                title = "در حال قطع اتصال",
                subtitle = detail,
                stateLabel = "در حال قطع",
                tone = ConnectionTone.WORKING,
                isWorking = true,
                isConnected = false,
                canDisconnect = false,
                primaryActionLabel = "در حال قطع اتصال..."
            )
            "failed" -> ConnectionPresentation(
                title = "اتصال ناموفق",
                subtitle = detail,
                stateLabel = "ناموفق",
                tone = ConnectionTone.FAILED,
                isWorking = false,
                isConnected = false,
                canDisconnect = false,
                primaryActionLabel = "تلاش دوباره"
            )
            "trial_expired" -> ConnectionPresentation(
                title = "دسترسی پایان یافت",
                subtitle = detail,
                stateLabel = "پایان دسترسی",
                tone = ConnectionTone.FAILED,
                isWorking = false,
                isConnected = false,
                canDisconnect = false,
                primaryActionLabel = "اتصال دوباره"
            )
            "session_unverified" -> ConnectionPresentation(
                title = "وضعیت نشست نامشخص",
                subtitle = detail,
                stateLabel = "نیازمند بررسی",
                tone = ConnectionTone.FAILED,
                isWorking = false,
                isConnected = false,
                canDisconnect = false,
                primaryActionLabel = "تلاش دوباره"
            )
            "disconnected" -> ConnectionPresentation(
                title = "اتصال قطع است",
                subtitle = detail,
                stateLabel = "قطع",
                tone = ConnectionTone.IDLE,
                isWorking = false,
                isConnected = false,
                canDisconnect = false,
                primaryActionLabel = "اتصال به سرور"
            )
            else -> ConnectionPresentation(
                title = "آماده اتصال",
                subtitle = detail,
                stateLabel = "آماده",
                tone = ConnectionTone.IDLE,
                isWorking = false,
                isConnected = false,
                canDisconnect = false,
                primaryActionLabel = "اتصال به سرور"
            )
        }
    }
}
