package ir.customer.vpn.tunnel

import java.util.concurrent.atomic.AtomicLong

/**
 * Monotonic token that tells a queued lifecycle operation whether it still
 * represents the latest connect/disconnect intent.
 *
 * Service commands are launched onto a thread pool, so a CONNECT issued before
 * a DISCONNECT can finish after it. Applying the stale CONNECT would leave the
 * tunnel up against the user's latest intent. Tokens are issued synchronously
 * on the service's main thread, while workers only read them.
 */
internal class LifecycleGate {
    private val latest = AtomicLong(0)

    fun issue(): Long = latest.incrementAndGet()

    /** Supersedes every pending operation, e.g. after a system VPN revoke. */
    fun invalidate(): Long = latest.incrementAndGet()

    fun isCurrent(token: Long): Boolean = latest.get() == token

    fun current(): Long = latest.get()
}
