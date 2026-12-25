package ir.customer.vpn.api

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * Bounded, authenticated liveness probe against the backend's own API.
 *
 * The socket is deliberately left unmodified: it is not passed to
 * `VpnService.protect()` and not bound to a `Network`, so it follows the process
 * default route. While this app's VPN is the default network that route is the TUN.
 *
 * A success proves only that an authenticated request/response round trip completed.
 * It does not prove that the packet left through the configured proxy, so it is
 * reported as `api_reachable` and never as `traffic_verified`.
 */
class ConnectivityProbe(
    private val baseUrl: String,
    private val bearerToken: String,
    private val connectTimeoutMs: Int = CONNECT_TIMEOUT_MS,
    private val readTimeoutMs: Int = READ_TIMEOUT_MS,
) {
    enum class Outcome {
        REACHABLE,
        UNREACHABLE,
    }

    init {
        require(connectTimeoutMs > 0) { "مهلت اتصال باید مثبت باشد." }
        require(readTimeoutMs > 0) { "مهلت دریافت باید مثبت باشد." }
    }

    suspend fun probe(): Outcome = withContext(Dispatchers.IO) {
        require(bearerToken.isNotBlank()) { "توکن دسترسی را وارد کن." }
        val url = URL(ServerApi.validateBaseUrl(baseUrl) + PROBE_PATH)
        val connection = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = connectTimeoutMs
            readTimeout = readTimeoutMs
            instanceFollowRedirects = false
            useCaches = false
            setRequestProperty("Accept", "application/json")
            setRequestProperty("Authorization", "Bearer $bearerToken")
        }
        try {
            if (connection.responseCode != HttpURLConnection.HTTP_OK) return@withContext Outcome.UNREACHABLE
            if (connection.contentLengthLong > MAX_RESPONSE_BYTES) {
                return@withContext Outcome.UNREACHABLE
            }
            val body = connection.inputStream.use { readBounded(it, MAX_RESPONSE_BYTES) }
            if (parsesReachable(body)) Outcome.REACHABLE else Outcome.UNREACHABLE
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // Timeouts, TLS failures, and malformed responses are all "unreachable".
            // Never log the endpoint, token, or raw error text.
            Outcome.UNREACHABLE
        } finally {
            connection.disconnect()
        }
    }

    companion object {
        internal const val PROBE_PATH = "/v1/connectivity/probe"
        internal const val MAX_RESPONSE_BYTES = 512
        private const val CONNECT_TIMEOUT_MS = 5_000
        private const val READ_TIMEOUT_MS = 5_000

        /** Reads at most [maxBytes]; returns null when the stream exceeds the cap. */
        internal fun readBounded(input: InputStream, maxBytes: Int): String? {
            require(maxBytes > 0)
            val output = java.io.ByteArrayOutputStream()
            val buffer = ByteArray(256)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                if (output.size() + count > maxBytes) return null
                output.write(buffer, 0, count)
            }
            return output.toString(Charsets.UTF_8.name())
        }

        internal fun parsesReachable(body: String?): Boolean {
            if (body == null || body.length > MAX_RESPONSE_BYTES) return false
            return runCatching { JSONObject(body).opt("reachable") == true }.getOrDefault(false)
        }
    }
}
