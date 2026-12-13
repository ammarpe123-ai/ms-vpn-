package ir.customer.vpn.ui

import ir.customer.vpn.api.ApiException
import java.io.IOException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLException

/**
 * Converts internal failures into fixed Persian messages.
 *
 * Raw exception text is never forwarded to the UI: it may contain a bearer URL,
 * a token, a customer hostname, or a configuration fragment.
 */
object UserFacingError {
    const val GENERIC = "خطایی رخ داد؛ لطفاً دوباره تلاش کن."
    const val FOREGROUND_START_FAILED =
        "اجازه نمایش سرویس VPN در پس‌زمینه صادر نشد؛ برنامه را دوباره باز کن."

    fun forServerList(error: Throwable): String = when (error) {
        is ApiException -> when {
            error.isAuthorizationFailure ->
                "دسترسی به پنل سرورها مجاز نیست؛ توکن یا وضعیت اشتراک را بررسی کن."
            error.statusCode == 404 -> "فهرست سرورها در پنل پیدا نشد."
            error.statusCode in 500..599 ->
                "پنل سرورها موقتاً در دسترس نیست؛ کمی بعد دوباره تلاش کن."
            else -> "دریافت فهرست سرورها ناموفق بود."
        }
        is UnknownHostException -> "آدرس پنل سرورها پیدا نشد؛ اتصال اینترنت و آدرس API را بررسی کن."
        is SocketTimeoutException -> "پاسخ پنل سرورها دیر رسید؛ دوباره تلاش کن."
        is SSLException -> "ارتباط امن با پنل سرورها برقرار نشد."
        is IOException -> "ارتباط با پنل سرورها برقرار نشد؛ اینترنت را بررسی کن."
        is IllegalArgumentException -> "آدرس API یا توکن دسترسی معتبر نیست."
        else -> GENERIC
    }

    fun forConfigFetch(error: Throwable): String = when (error) {
        is ApiException -> when {
            error.isAuthorizationFailure ->
                "دسترسی به پیکربندی این سرور مجاز نیست؛ اشتراک یا توکن را بررسی کن."
            error.statusCode == 404 -> "پیکربندی این سرور در پنل پیدا نشد."
            error.statusCode in 500..599 -> "پنل موقتاً در دسترس نیست؛ دوباره تلاش کن."
            else -> "دریافت پیکربندی سرور ناموفق بود."
        }
        is IOException -> "ارتباط با پنل برای دریافت پیکربندی برقرار نشد."
        is IllegalArgumentException -> "درخواست پیکربندی معتبر نیست."
        else -> "دریافت پیکربندی سرور ناموفق بود."
    }

    fun forSubscription(error: Throwable): String = when (error) {
        is SSLException -> "ارتباط امن با لینک اشتراک برقرار نشد."
        is SocketTimeoutException -> "دریافت اشتراک بیش از حد طول کشید؛ دوباره تلاش کن."
        is UnknownHostException -> "آدرس اشتراک پیدا نشد؛ لینک را بررسی کن."
        is IOException -> "دریافت اشتراک ناموفق بود؛ اتصال اینترنت را بررسی کن."
        is IllegalArgumentException -> "لینک اشتراک یا محتوای آن معتبر نیست."
        else -> "تبدیل اشتراک ناموفق بود."
    }

    fun forConnectStart(error: Throwable): String = when (error) {
        is SecurityException -> "اجازه شروع سرویس VPN صادر نشد."
        is IllegalStateException -> "شروع سرویس VPN در وضعیت فعلی ممکن نشد؛ دوباره تلاش کن."
        else -> "شروع سرویس VPN ممکن نشد؛ دوباره تلاش کن."
    }

    fun forDisconnectStart(): String =
        "ارسال درخواست قطع اتصال ممکن نشد؛ دوباره تلاش کن."

    fun forVpnStart(error: Throwable): String = when (error) {
        is SecurityException -> "مجوز VPN اندروید صادر نشده است."
        is ApiException -> if (error.isAuthorizationFailure) {
            "دسترسی این حساب منقضی یا لغو شده است."
        } else {
            "سرور مجوز اتصال را نپذیرفت."
        }
        is IllegalArgumentException, is IllegalStateException ->
            "پیکربندی اتصال معتبر نیست یا توسط هسته رد شد."
        is IOException -> "ارتباط با سرور برقرار نشد؛ اتصال اینترنت را بررسی کن."
        else -> "راه‌اندازی VPN ناموفق بود؛ دوباره تلاش کن."
    }
}
