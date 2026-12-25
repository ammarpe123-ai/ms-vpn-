package ir.customer.vpn.config

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.IOException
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
    init {
        require(maxBytes > 0) { "حداکثر حجم اشتراک باید مثبت باشد." }
        require(connectTimeoutMs > 0) { "مهلت اتصال باید مثبت باشد." }
        require(readTimeoutMs > 0) { "مهلت دریافت باید مثبت باشد." }
    }

    suspend fun fetch(subscriptionUrl: String): String = withContext(Dispatchers.IO) {
        require(subscriptionUrl.length <= MAX_URL_CHARS) { "آدرس اشتراک بیش از حد طولانی است." }
        var current = try { URL(subscriptionUrl) } catch (_: Exception) {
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
                    val next = try { URL(current, location) } catch (_: Exception) {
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

                val declaredLength = connection.getHeaderFieldLong("Content-Length", -1L)
                if (declaredLength > maxBytes.toLong()) {
                    throw IllegalStateException("حجم اشتراک از سقف مجاز بیشتر است.")
                }

                val output = ByteArrayOutputStream()
                try {
                    connection.inputStream.use { input ->
                        val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
                        var total = 0L
                        while (true) {
                            val count = input.read(buffer)
                            if (count < 0) break
                            total += count.toLong()
                            if (total > maxBytes.toLong()) {
                                throw IllegalStateException("حجم اشتراک از سقف مجاز بیشتر است.")
                            }
                            output.write(buffer, 0, count)
                        }
                    }
                } catch (_: IOException) {
                    throw IllegalStateException("دریافت محتوای اشتراک ناموفق بود.")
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
        const val MAX_URL_CHARS = 8 * 1024
        val REDIRECT_CODES = setOf(301, 302, 303, 307, 308)
    }
}
