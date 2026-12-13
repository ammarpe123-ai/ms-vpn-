package ir.customer.vpn.api

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL

data class TrialSession(val sessionId: String, val remainingSeconds: Long)

/**
 * Carries the HTTP status so the tunnel can react to an authoritative server
 * rejection immediately instead of treating it as a transient network failure.
 */
class ApiException(val statusCode: Int, message: String) : IllegalStateException(message) {
    /** 401/403 mean the credential or entitlement is no longer valid. */
    val isAuthorizationFailure: Boolean get() = statusCode == 401 || statusCode == 403

    /** The session is gone or no longer authorized; retrying cannot recover it. */
    val isTerminalSessionFailure: Boolean
        get() = statusCode == 401 || statusCode == 403 || statusCode == 404
}

data class TrialStatus(val active: Boolean, val remainingSeconds: Long)

data class VpnServer(
    val id: Int,
    val name: String,
    val protocol: String,
    val region: String,
    val isFree: Boolean,
    val enabled: Boolean
)

class ServerApi(
    private val baseUrl: String,
    private val bearerToken: String,
    private val connectTimeoutMs: Int = 10_000,
    private val readTimeoutMs: Int = 15_000
) {
    suspend fun listServers(): List<VpnServer> = withContext(Dispatchers.IO) {
        val body = request("/v1/servers")
        parseServerList(body)
    }

    suspend fun startSession(): TrialSession = withContext(Dispatchers.IO) {
        val body = request("/v1/sessions/start", method = "POST")
        parseTrialSession(body)
    }

    suspend fun heartbeat(sessionId: String): TrialStatus = withContext(Dispatchers.IO) {
        require(sessionId.matches(Regex("[a-fA-F0-9]{32,128}"))) { "شناسه نشست نامعتبر است." }
        val body = request("/v1/sessions/$sessionId/heartbeat", method = "POST")
        parseTrialStatus(body)
    }

    suspend fun stopSession(sessionId: String) = withContext(Dispatchers.IO) {
        require(sessionId.matches(Regex("[a-fA-F0-9]{32,128}"))) { "شناسه نشست نامعتبر است." }
        request("/v1/sessions/$sessionId/stop", method = "POST")
        Unit
    }

    suspend fun fetchConfig(serverId: Int): String = withContext(Dispatchers.IO) {
        require(serverId > 0) { "شناسه سرور نامعتبر است." }
        val body = request("/v1/servers/$serverId/config")
        JSONObject(body).optString("config").takeIf { it.isNotBlank() }
            ?: throw IllegalStateException("پیکربندی سرور خالی است.")
    }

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
                val detail = runCatching { JSONObject(response).optString("detail") }.getOrNull()
                throw ApiException(
                    status,
                    detail?.takeIf { it.isNotBlank() } ?: "خطای سرور: HTTP $status"
                )
            }
            return response
        } finally {
            connection.disconnect()
        }
    }

    companion object {
        private const val MAX_RESPONSE_BYTES = 2 * 1024 * 1024

        internal fun validateBaseUrl(baseUrl: String): String {
            val normalized = baseUrl.trim().trimEnd('/')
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
            require(id.matches(Regex("[a-fA-F0-9]{32,128}"))) { "شناسه نشست نامعتبر است." }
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
