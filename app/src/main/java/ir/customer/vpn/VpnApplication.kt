package ir.customer.vpn

import android.app.Application
import android.util.Log
import ir.customer.vpn.tunnel.VpnFailures

/**
 * Leaves a bounded, secret-free trace for any uncaught Java/Kotlin exception before the
 * platform tears the process down. A user-reported "crash on Connect" then shows the
 * failing class and a sanitized message in logcat without ever writing configuration,
 * tokens, or server credentials. The previous handler is always invoked so crash
 * semantics are unchanged.
 */
class VpnApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, error ->
            runCatching {
                Log.e(
                    TAG,
                    "Uncaught exception on ${thread.name}: " +
                        "${error.javaClass.name}: ${VpnFailures.sanitize(error.message)}",
                )
            }
            previous?.uncaughtException(thread, error)
        }
    }

    private companion object {
        const val TAG = "MSVPN-CRASH"
    }
}
