package ir.customer.vpn.tunnel

import kotlinx.coroutines.CancellationException

/**
 * Decides how the VPN host treats throwables that cross the native libbox boundary.
 *
 * Native/JNI failures surface as [LinkageError] subtypes (for example
 * `UnsatisfiedLinkError` when the packaged `libbox.so` is missing or built for a
 * different ABI) or as other [Error] subtypes. A `catch (Exception)` misses all of
 * them, so they escape the service coroutine and reach the process-wide uncaught
 * handler, which terminates the whole app because the [android.net.VpnService] runs in
 * the same process as the UI. Such failures are reported as a start failure instead.
 *
 * [CancellationException] must still propagate so coroutine cancellation is honoured,
 * and JVM faults ([VirtualMachineError]) are rethrown because the process is not in a
 * state where recovery is meaningful.
 */
object FatalErrorPolicy {
    fun mustPropagate(error: Throwable): Boolean =
        error is CancellationException || error is VirtualMachineError
}

/**
 * Runs [block], converting recoverable throwables (including native [Error]s) into a
 * failed [Result] while letting cancellation and JVM faults propagate.
 */
inline fun <T> runCatchingFatal(block: () -> T): Result<T> = try {
    Result.success(block())
} catch (error: Throwable) {
    if (FatalErrorPolicy.mustPropagate(error)) throw error
    Result.failure(error)
}
