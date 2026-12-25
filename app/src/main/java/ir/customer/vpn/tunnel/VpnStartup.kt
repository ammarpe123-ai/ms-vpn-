package ir.customer.vpn.tunnel

/**
 * Bounded core-startup policy.
 *
 * The deadline is a watchdog for the user-visible CONNECTING state. It does not claim
 * that a blocking native libbox call can be cancelled: the only safe abort available
 * through the pinned binding is [io.nekohasekai.libbox.CommandServer.closeService],
 * which sets libbox's own start-interrupted flag and closes any instance that finishes
 * starting later.
 */
object StartupTimeout {
    const val DEFAULT_MS = 30_000L
    const val MIN_MS = 1L
    const val MAX_MS = 300_000L

    fun normalize(raw: Long?): Long = (raw ?: DEFAULT_MS).coerceIn(MIN_MS, MAX_MS)
}

/**
 * One startup attempt. The state is only mutated by the lifecycle owner, but the start
 * thread reads [isPending] to avoid entering the native call after an abort.
 */
class StartupAttempt(
    val generation: Long,
    nowMillis: Long,
    timeoutMillis: Long,
) {
    enum class State {
        STARTING,
        ADOPTED,
        TIMED_OUT,
        CANCELLED,
        FAILED,
    }

    val deadlineAtMillis: Long = nowMillis + StartupTimeout.normalize(timeoutMillis)

    @Volatile
    var state: State = State.STARTING
        private set

    val isPending: Boolean
        get() = state == State.STARTING

    fun timeout(): Boolean = transition(State.TIMED_OUT)

    fun cancel(): Boolean = transition(State.CANCELLED)

    fun fail(): Boolean = transition(State.FAILED)

    fun adopt(): Boolean = transition(State.ADOPTED)

    fun remainingMillis(nowMillis: Long): Long =
        (deadlineAtMillis - nowMillis).coerceAtLeast(0L)

    private fun transition(target: State): Boolean {
        if (state != State.STARTING) return false
        state = target
        return true
    }
}

/** What the service must do with the result of a native start call. */
enum class StartupDecision {
    ADOPT,
    DISCARD_TIMED_OUT,
    DISCARD_CANCELLED,
    DISCARD_FAILED,
    DISCARD_STALE,
}

/**
 * Decides whether a returned native start may become the active tunnel.
 *
 * A late return is never adopted. A success without an observed TUN is a failure even
 * when libbox returned without throwing.
 */
object StartupResolution {
    fun resolve(
        attempt: StartupAttempt,
        isCurrent: Boolean,
        generationCurrent: Boolean,
        nativeSucceeded: Boolean,
        tunEstablished: Boolean,
    ): StartupDecision {
        if (!isCurrent) {
            if (attempt.isPending) attempt.cancel()
            return terminalDecision(attempt)
        }
        if (!attempt.isPending) return terminalDecision(attempt)
        if (!generationCurrent) {
            attempt.cancel()
            return StartupDecision.DISCARD_CANCELLED
        }
        if (!nativeSucceeded) {
            attempt.fail()
            return StartupDecision.DISCARD_FAILED
        }
        if (!tunEstablished) {
            attempt.fail()
            return StartupDecision.DISCARD_FAILED
        }
        return if (attempt.adopt()) StartupDecision.ADOPT else StartupDecision.DISCARD_STALE
    }

    private fun terminalDecision(attempt: StartupAttempt): StartupDecision = when (attempt.state) {
        StartupAttempt.State.TIMED_OUT -> StartupDecision.DISCARD_TIMED_OUT
        StartupAttempt.State.CANCELLED -> StartupDecision.DISCARD_CANCELLED
        StartupAttempt.State.FAILED -> StartupDecision.DISCARD_FAILED
        StartupAttempt.State.ADOPTED,
        StartupAttempt.State.STARTING,
        -> StartupDecision.DISCARD_STALE
    }
}

/**
 * Process-wide ownership of the single native libbox core.
 *
 * A service instance can be destroyed while its blocking start is still running. A new
 * instance must not start a second core while the previous one is being aborted.
 */
class CoreGate {
    private var owner: Long = 0L
    private var nextToken: Long = 0L

    @Synchronized
    fun tryAcquire(): Long? {
        if (owner != 0L) return null
        val token = ++nextToken
        owner = token
        return token
    }

    @Synchronized
    fun release(token: Long) {
        if (owner == token) owner = 0L
    }

    @Synchronized
    fun isHeld(): Boolean = owner != 0L

    companion object {
        val processWide = CoreGate()
    }
}
