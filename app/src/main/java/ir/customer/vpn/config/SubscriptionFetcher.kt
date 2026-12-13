package ir.customer.vpn.config

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * Fetches a subscription over HTTPS only. The URL is treated as a bearer secret:
 * it is never logged, placed in exceptions, or written to disk by this class.
 */
class SubscriptionFetcher(
    private val maxBytes: Int = 2 * 1024 * 1024,
    private val connectTimeoutMs: Int = 10_000,
    private val readTimeoutMs: Int = 15_000
) {
    suspend fun fetch(subscriptionUrl: String): String = withContext(Dispatchers.IO) {
        // MalformedURLException embeds the original string, which may contain a
        // bearer token. Replace it before the message can reach the UI or logs.
        var current = runCatching { URL(subscriptionUrl) }.getOrElse {
            throw IllegalArgumentException("آدرس اشتراک معتبر نیست.")
        }
        require(current.protocol.equals("https", ignoreCase = true)) {
            "لینک اشتراک باید HTTPS باشد."
        }
        require(current.userInfo == null) { "اطلاعات ورود نباید داخل آدرس URL قرار بگیرد." }

        repeat(MAX_REDIRECTS + 1) { redirectCount ->
            val connection = (current.openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = false
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                requestMethod = "GET"
                setRequestProperty("Accept", "text/plain, application/json, */*")
                setRequestProperty("User-Agent", "CustomerVPN-Android")
            }

            try {
                val status = connection.responseCode
                if (status in REDIRECT_CODES) {
                    if (redirectCount == MAX_REDIRECTS) {
                        throw IllegalStateException("تعداد تغییرمسیرهای اشتراک بیش از حد مجاز است.")
                    }
                    val location = connection.getHeaderField("Location")
                        ?: throw IllegalStateException("پاسخ تغییرمسیر معتبر نیست.")
                    val next = runCatching { URL(current, location) }.getOrElse {
                        throw IllegalStateException("آدرس تغییرمسیر معتبر نیست.")
                    }
                    require(next.protocol.equals("https", ignoreCase = true)) {
                        "تغییرمسیر ناامن از HTTPS رد شد."
                    }
                    require(next.userInfo == null) { "آدرس تغییرمسیر نامعتبر است." }
                    current = next
                    return@repeat
                }

                if (status !in 200..299) {
                    throw IllegalStateException("دریافت اشتراک ناموفق بود (HTTP $status).")
                }

                val output = ByteArrayOutputStream()
                connection.inputStream.use { input ->
                    val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
                    var total = 0
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        total += count
                        if (total > maxBytes) {
                            throw IllegalStateException("حجم اشتراک از سقف مجاز بیشتر است.")
                        }
                        output.write(buffer, 0, count)
                    }
                }
                return@withContext output.toString(Charsets.UTF_8.name())
            } finally {
                connection.disconnect()
            }
        }
        throw IllegalStateException("دریافت اشتراک کامل نشد.")
    }

    private companion object {
        const val MAX_REDIRECTS = 3
        val REDIRECT_CODES = setOf(301, 302, 303, 307, 308)
    }
}
