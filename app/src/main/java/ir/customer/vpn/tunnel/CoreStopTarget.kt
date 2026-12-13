package ir.customer.vpn.tunnel

/**
 * Decides whether a deferred sing-box stop callback may tear down a core.
 *
 * A stop callback runs off the engine thread and must wait for the lifecycle
 * lock. During that wait a newer connect or disconnect can be issued, so a
 * command generation captured when the callback fired is already stale even
 * though the stopped core is still the live one. Only instance identity proves
 * that the core being cleaned up is the core this callback observed.
 */
internal object CoreStopTarget {
    fun <T : Any> shouldStop(observed: T?, current: T?): Boolean =
        observed != null && observed === current
}
