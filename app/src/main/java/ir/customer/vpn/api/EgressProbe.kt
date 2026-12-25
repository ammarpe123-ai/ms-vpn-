package ir.customer.vpn.api

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.SecureRandom
import java.util.Base64

/**
 * Server-observed source address for one egress probe.
 *
 * [nonce] is a client-generated correlation value echoed by the backend; it is not
 * a credential. [observedIp] is the source address the backend saw for this request.
 */
data class EgressObservation(val nonce: String, val observedIp: String)

/**
 * Bounded, authenticated request to the backend's egress endpoint.
 *
 * Like [ConnectivityProbe], the socket is intentionally left unmodified, so it uses
 * the process default route. While this app's VPN is the default network that route
 * is the TUN, which means the backend observes the address the configured outbound
 * actually used. The response alone is not a verification: it only becomes evidence
 * when [ir.customer.vpn.tunnel.EgressVerifier] can compare it with a direct baseline.
 */
object EgressProbe {
    internal const val EGRESS_PATH = "/v1/connectivity/egress"
    internal const val MAX_RESPONSE_BYTES = 512

    private val NONCE_PATTERN = Regex("[A-Za-z0-9_-]{1,64}")
    private val secureRandom = SecureRandom()

    fun newNonce(): String {
        val bytes = ByteArray(16)
        secureRandom.nextBytes(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    suspend fun probe(baseUrl: String, bearerToken: String, nonce: String): EgressObservation? =
        withContext(Dispatchers.IO) {
            require(NONCE_PATTERN.matches(nonce)) { "nonce نامعتبر است." }
            require(bearerToken.isNotBlank()) { "توکن دسترسی را وارد کن." }
            val url = URL(ServerApi.validateBaseUrl(baseUrl) + "$EGRESS_PATH?nonce=$nonce")
            val connection = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                instanceFollowRedirects = false
                useCaches = false
                setRequestProperty("Accept", "application/json")
                setRequestProperty("Authorization", "Bearer $bearerToken")
            }
            execute(connection, nonce)
        }

    /**
     * Performs the request on an already configured connection. Kept separate so the
     * status, size cap, and nonce correlation can be exercised over a real socket.
     */
    internal fun execute(connection: HttpURLConnection, nonce: String): EgressObservation? {
        try {
            if (connection.responseCode != HttpURLConnection.HTTP_OK) return null
            if (connection.contentLengthLong > MAX_RESPONSE_BYTES) return null
            val body = connection.inputStream.use {
                ConnectivityProbe.readBounded(it, MAX_RESPONSE_BYTES)
            } ?: return null
            return parse(body, nonce)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            // Timeouts, TLS failures, and malformed responses are all "no observation".
            // Never log the endpoint, token, or raw error text.
            return null
        } finally {
            connection.disconnect()
        }
    }

    /** Accepts only a bounded object whose nonce matches exactly and whose address is non-blank. */
    internal fun parse(body: String?, expectedNonce: String): EgressObservation? {
        if (body == null || body.length > MAX_RESPONSE_BYTES) return null
        return runCatching {
            val item = JSONObject(body)
            val nonce = item.optString("nonce")
            val observedIp = item.optString("observed_ip")
            if (nonce == expectedNonce && NONCE_PATTERN.matches(nonce) && observedIp.isNotBlank()) {
                EgressObservation(nonce, observedIp)
            } else {
                null
            }
        }.getOrNull()
    }

    private const val CONNECT_TIMEOUT_MS = 5_000
    private const val READ_TIMEOUT_MS = 5_000
}
