package ir.customer.vpn.tunnel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnStartupTest {
    @Test
    fun startupTimeoutIsBoundedAndConfigurable() {
        assertEquals(StartupTimeout.DEFAULT_MS, StartupTimeout.normalize(null))
        assertEquals(StartupTimeout.MIN_MS, StartupTimeout.normalize(0))
        assertEquals(StartupTimeout.MIN_MS, StartupTimeout.normalize(-5))
        assertEquals(StartupTimeout.MAX_MS, StartupTimeout.normalize(Long.MAX_VALUE))
        assertEquals(12_345L, StartupTimeout.normalize(12_345L))
    }

    @Test
    fun attemptTracksDeadlineAndRemainingTime() {
        val attempt = StartupAttempt(generation = 7, nowMillis = 1_000, timeoutMillis = 5_000)
        assertEquals(6_000L, attempt.deadlineAtMillis)
        assertEquals(2_500L, attempt.remainingMillis(3_500))
        assertEquals(0L, attempt.remainingMillis(99_999))
        assertTrue(attempt.isPending)
    }

    @Test
    fun timeoutIsOneWayAndPreventsLateAdoption() {
        val attempt = StartupAttempt(1, nowMillis = 0, timeoutMillis = 100)
        assertTrue(attempt.timeout())
        assertFalse("a second timeout must not be reported", attempt.timeout())
        assertEquals(StartupAttempt.State.TIMED_OUT, attempt.state)
        assertFalse(attempt.isPending)
        assertFalse("a timed-out attempt must never be adopted", attempt.adopt())
        assertFalse(attempt.cancel())
        assertFalse(attempt.fail())
    }

    @Test
    fun cancellationIsOneWayAndPreventsLateAdoption() {
        val attempt = StartupAttempt(1, nowMillis = 0, timeoutMillis = 100)
        assertTrue(attempt.cancel())
        assertFalse(attempt.cancel())
        assertEquals(StartupAttempt.State.CANCELLED, attempt.state)
        assertFalse(attempt.adopt())
        assertFalse(attempt.timeout())
    }

    @Test
    fun lateNativeSuccessAfterTimeoutIsDiscarded() {
        val attempt = StartupAttempt(1, nowMillis = 0, timeoutMillis = 100)
        assertTrue(attempt.timeout())

        val decision = StartupResolution.resolve(
            attempt = attempt,
            isCurrent = false,
            generationCurrent = true,
            nativeSucceeded = true,
            tunEstablished = true,
        )

        assertEquals(StartupDecision.DISCARD_TIMED_OUT, decision)
        assertEquals(StartupAttempt.State.TIMED_OUT, attempt.state)
    }

    @Test
    fun lateNativeSuccessAfterDisconnectIsDiscarded() {
        val attempt = StartupAttempt(1, nowMillis = 0, timeoutMillis = 100)
        assertTrue(attempt.cancel())

        val decision = StartupResolution.resolve(
            attempt = attempt,
            isCurrent = false,
            generationCurrent = false,
            nativeSucceeded = true,
            tunEstablished = true,
        )

        assertEquals(StartupDecision.DISCARD_CANCELLED, decision)
        assertEquals(StartupAttempt.State.CANCELLED, attempt.state)
    }

    @Test
    fun staleAttemptIsCancelledEvenIfNativeStartSucceeded() {
        val attempt = StartupAttempt(1, nowMillis = 0, timeoutMillis = 100)

        val decision = StartupResolution.resolve(
            attempt = attempt,
            isCurrent = false,
            generationCurrent = true,
            nativeSucceeded = true,
            tunEstablished = true,
        )

        assertEquals(StartupDecision.DISCARD_CANCELLED, decision)
        assertEquals(StartupAttempt.State.CANCELLED, attempt.state)
    }

    @Test
    fun generationMismatchCancelsAPendingAttempt() {
        val attempt = StartupAttempt(1, nowMillis = 0, timeoutMillis = 100)

        val decision = StartupResolution.resolve(
            attempt = attempt,
            isCurrent = true,
            generationCurrent = false,
            nativeSucceeded = true,
            tunEstablished = true,
        )

        assertEquals(StartupDecision.DISCARD_CANCELLED, decision)
        assertEquals(StartupAttempt.State.CANCELLED, attempt.state)
    }

    @Test
    fun nativeFailureIsDiscardedAndCannotBeAdopted() {
        val attempt = StartupAttempt(1, nowMillis = 0, timeoutMillis = 100)

        val decision = StartupResolution.resolve(
            attempt = attempt,
            isCurrent = true,
            generationCurrent = true,
            nativeSucceeded = false,
            tunEstablished = true,
        )

        assertEquals(StartupDecision.DISCARD_FAILED, decision)
        assertEquals(StartupAttempt.State.FAILED, attempt.state)
        assertFalse(attempt.adopt())
    }

    @Test
    fun coreSuccessWithoutAnObservedTunIsNotReportedAsConnected() {
        val attempt = StartupAttempt(1, nowMillis = 0, timeoutMillis = 100)

        val decision = StartupResolution.resolve(
            attempt = attempt,
            isCurrent = true,
            generationCurrent = true,
            nativeSucceeded = true,
            tunEstablished = false,
        )

        assertEquals(StartupDecision.DISCARD_FAILED, decision)
        assertEquals(StartupAttempt.State.FAILED, attempt.state)
    }

    @Test
    fun coreSuccessWithAnObservedTunIsAdoptedOnce() {
        val attempt = StartupAttempt(1, nowMillis = 0, timeoutMillis = 100)

        val decision = StartupResolution.resolve(
            attempt = attempt,
            isCurrent = true,
            generationCurrent = true,
            nativeSucceeded = true,
            tunEstablished = true,
        )

        assertEquals(StartupDecision.ADOPT, decision)
        assertEquals(StartupAttempt.State.ADOPTED, attempt.state)

        val second = StartupResolution.resolve(
            attempt = attempt,
            isCurrent = true,
            generationCurrent = true,
            nativeSucceeded = true,
            tunEstablished = true,
        )
        assertEquals(StartupDecision.DISCARD_STALE, second)
    }

    @Test
    fun processGateAllowsOnlyOneCoreOwnerAndIgnoresWrongRelease() {
        val gate = CoreGate()
        assertFalse(gate.isHeld())
        val token = gate.tryAcquire()
        assertNotNull(token)
        assertTrue(gate.isHeld())
        assertNull("a second core must not acquire the process gate", gate.tryAcquire())

        gate.release(checkNotNull(token) + 1)
        assertTrue("a wrong token must not release the gate", gate.isHeld())

        gate.release(checkNotNull(token))
        assertFalse(gate.isHeld())
        assertNotNull(gate.tryAcquire())
    }
}
