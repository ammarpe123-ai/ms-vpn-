package ir.customer.vpn.api

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL

class ApiHttpException(val statusCode: Int) : IllegalStateException("درخواست به سرور ناموفق بود (HTTP $statusCode).")

data class TrialSession(val sessionId: String, val remainingSeconds: Long)

data class TrialStatus(val active: Boolean, val remainingSeconds: Long)

data class VpnServer(
    val id: Int,
    val name: String,
    val protocol: String,
    val region: String,
    val isFree: Boolean,
    val enabled: Boolean
)

data class AccountStatus(
    val subscriptionActive: Boolean,
    val subscriptionExpiresAt: Long?,
    val freeSecondsRemaining: Long,
    val freeLimitSeconds: Long,
    val activeSession: Boolean,
    val remainingSeconds: Long,
    val serverTime: Long
)

class ServerApi(
    private val baseUrl: String,
    private val bearerToken: String,
    private val connectTimeoutMs: Int = 10_000,
    private val readTimeoutMs: Int = 15_000
) {
    init {
        require(connectTimeoutMs > 0) { "مهلت اتصال باید مثبت باشد." }
        require(readTimeoutMs > 0) { "مهلت دریافت باید مثبت باشد." }
    }

    suspend fun listServers(): List<VpnServer> = withContext(Dispatchers.IO) {
        val body = request("/v1/servers")
        parseServerList(body)
    }

    suspend fun startSession(serverId: Int? = null): TrialSession = withContext(Dispatchers.IO) {
        require(serverId == null || serverId > 0) { "شناسه سرور نامعتبر است." }
        val path = serverId?.let { "/v1/sessions/start?server_id=$it" } ?: "/v1/sessions/start"
        val body = request(path, method = "POST")
        parseTrialSession(body)
    }

    suspend fun heartbeat(sessionId: String): TrialStatus = withContext(Dispatchers.IO) {
        require(isValidSessionId(sessionId)) { "شناسه نشست نامعتبر است." }
        val body = request("/v1/sessions/$sessionId/heartbeat", method = "POST")
        parseTrialStatus(body)
    }

    suspend fun stopSession(sessionId: String) = withContext(Dispatchers.IO) {
        require(isValidSessionId(sessionId)) { "شناسه نشست نامعتبر است." }
        request("/v1/sessions/$sessionId/stop", method = "POST")
        Unit
    }

    suspend fun fetchConfig(serverId: Int): String = withContext(Dispatchers.IO) {
        require(serverId > 0) { "شناسه سرور نامعتبر است." }
        val body = request("/v1/servers/$serverId/config")
        JSONObject(body).optString("config").takeIf { it.isNotBlank() }
            ?: throw IllegalStateException("پیکربندی سرور خالی است.")
    }

    suspend fun fetchAccountStatus(): AccountStatus = withContext(Dispatchers.IO) {
        parseAccountStatus(request("/v1/account/status"))
    }

    /**
     * Runs the bounded reachability probe against this API's own base URL and
     * credential. See [ConnectivityProbe] for exactly what a success does and does
     * not prove.
     */
    suspend fun probeReachability(): Boolean =
        ConnectivityProbe(baseUrl, bearerToken).probe() == ConnectivityProbe.Outcome.REACHABLE

    private fun request(path: String, method: String = "GET"): String {
        val normalized = validateBaseUrl(baseUrl)
        require(bearerToken.isNotBlank()) { "توکن دسترسی را وارد کن." }
        val url = URL(normalized + path)
        val connection = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = connectTimeoutMs
            readTimeout = readTimeoutMs
            setRequestProperty("Accept", "application/json")
            setRequestProperty("Authorization", "Bearer $bearerToken")
            instanceFollowRedirects = false
        }
        try {
            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val response = stream?.use { input ->
                val output = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                var total = 0
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    require(total <= MAX_RESPONSE_BYTES) { "پاسخ سرور بیش از حد مجاز است." }
                    output.write(buffer, 0, count)
                }
                String(output.toByteArray(), Charsets.UTF_8)
            }.orEmpty()
            if (status !in 200..299) {
                // Do not surface arbitrary backend error bodies: they may contain credentials,
                // internal diagnostics, or user-controlled markup.
                throw ApiHttpException(status)
            }
            return response
        } finally {
            connection.disconnect()
        }
    }

    companion object {
        private val SESSION_ID_PATTERN = Regex("(?:[A-Za-z0-9_-]{43}|[a-f0-9]{64})")

        internal fun isValidSessionId(sessionId: String): Boolean =
            SESSION_ID_PATTERN.matches(sessionId)

        private const val MAX_RESPONSE_BYTES = 2 * 1024 * 1024
        private const val MAX_BASE_URL_CHARS = 2 * 1024

        internal fun validateBaseUrl(baseUrl: String): String {
            val normalized = baseUrl.trim().trimEnd('/')
            require(normalized.length <= MAX_BASE_URL_CHARS) { "آدرس API بیش از حد طولانی است." }
            require(normalized.startsWith("https://", ignoreCase = true)) {
                "آدرس API باید با HTTPS شروع شود."
            }
            val url = URL(normalized)
            require(url.protocol.equals("https", ignoreCase = true) && !url.host.isNullOrBlank()) {
                "فقط آدرس معتبر HTTPS مجاز است."
            }
            require(url.userInfo == null) { "آدرس API نباید شامل اطلاعات ورود باشد." }
            require(url.query == null && url.ref == null) {
                "آدرس API نباید شامل query یا fragment باشد."
            }
            return normalized
        }

        internal fun parseTrialSession(json: String): TrialSession {
            val item = JSONObject(json)
            val id = item.getString("session_id")
            require(isValidSessionId(id)) { "شناسه نشست نامعتبر است." }
            val remaining = item.getLong("remaining_seconds")
            require(remaining in 1..5400) { "زمان باقی‌مانده نامعتبر است." }
            return TrialSession(id, remaining)
        }

        internal fun parseTrialStatus(json: String): TrialStatus {
            val item = JSONObject(json)
            val remaining = item.getLong("remaining_seconds")
            require(remaining in 0..5400) { "زمان باقی‌مانده نامعتبر است." }
            return TrialStatus(item.getBoolean("active"), remaining)
        }

        internal fun parseAccountStatus(json: String): AccountStatus {
            val item = JSONObject(json)
            val limit = item.getLong("free_limit_seconds")
            val freeRemaining = item.getLong("free_seconds_remaining")
            val remaining = item.getLong("remaining_seconds")
            val serverTime = item.getLong("server_time")
            val expiresAt = if (item.isNull("subscription_expires_at")) {
                null
            } else {
                item.getLong("subscription_expires_at")
            }
            require(limit in 1..86_400) { "سقف زمان رایگان نامعتبر است." }
            require(freeRemaining in 0..limit) { "زمان رایگان باقی‌مانده نامعتبر است." }
            require(remaining in 0..limit) { "زمان باقی‌مانده نشست نامعتبر است." }
            require(serverTime > 0) { "زمان سرور نامعتبر است." }
            require(expiresAt == null || expiresAt > 0) { "تاریخ پایان اشتراک نامعتبر است." }
            return AccountStatus(
                subscriptionActive = item.getBoolean("subscription_active"),
                subscriptionExpiresAt = expiresAt,
                freeSecondsRemaining = freeRemaining,
                freeLimitSeconds = limit,
                activeSession = item.getBoolean("active_session"),
                remainingSeconds = remaining,
                serverTime = serverTime
            )
        }

        internal fun parseServerList(json: String): List<VpnServer> {
            val array = JSONArray(json)
            return buildList(array.length()) {
                for (index in 0 until array.length()) {
                    val item = array.getJSONObject(index)
                    val id = item.getInt("id")
                    val name = item.getString("name").trim()
                    val protocol = item.getString("protocol").trim().lowercase()
                    val region = item.getString("region").trim()
                    require(id > 0) { "شناسه سرور دریافتی نامعتبر است." }
                    require(name.isNotBlank()) { "نام سرور خالی است." }
                    require(protocol.isNotBlank()) { "پروتکل سرور خالی است." }
                    require(region.isNotBlank()) { "موقعیت سرور خالی است." }
                    add(
                        VpnServer(
                            id = id,
                            name = name,
                            protocol = protocol,
                            region = region,
                            isFree = item.optBoolean("is_free", false),
                            enabled = item.optBoolean("enabled", true)
                        )
                    )
                }
            }
        }
    }
}
