package ir.customer.vpn.tunnel

import kotlinx.coroutines.CancellationException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Regression guard for the fatal-error boundary around the native libbox calls.
 *
 * A `catch (Exception)` misses [LinkageError] (for example `UnsatisfiedLinkError` when
 * the packaged `libbox.so` is absent for the device ABI) and other [Error] subtypes.
 * Because the VpnService shares the app process, such a throwable escaping the service
 * coroutine terminates the whole app. [runCatchingFatal] must convert those into a
 * failed result while still honouring cancellation and JVM faults.
 */
class FatalErrorPolicyTest {
    @Test
    fun nativeLinkageErrorIsRecoverableNotFatal() {
        val result = runCatchingFatal<Unit> { throw UnsatisfiedLinkError("libbox.so not found") }
        assertTrue("UnsatisfiedLinkError must be reported as a start failure", result.isFailure)
        assertTrue(result.exceptionOrNull() is LinkageError)
    }

    @Test
    fun genericErrorIsRecoverable() {
        val result = runCatchingFatal<Unit> { throw AssertionError("native assertion") }
        assertTrue(result.isFailure)
    }

    @Test
    fun ordinaryExceptionIsRecoverable() {
        val error = IllegalStateException("core start failed")
        val result = runCatchingFatal<Unit> { throw error }
        assertTrue(result.isFailure)
        assertSame(error, result.exceptionOrNull())
    }

    @Test
    fun successIsPreserved() {
        val result = runCatchingFatal { 42 }
        assertEquals(42, result.getOrNull())
        assertTrue(result.isSuccess)
    }

    @Test
    fun cancellationIsRethrown() {
        val cancellation = CancellationException("cancelled")
        try {
            runCatchingFatal<Unit> { throw cancellation }
            fail("CancellationException must propagate, not be swallowed")
        } catch (caught: CancellationException) {
            assertSame(cancellation, caught)
        }
    }

    @Test
    fun virtualMachineErrorIsRethrown() {
        try {
            runCatchingFatal<Unit> { throw OutOfMemoryError("jvm fault") }
            fail("VirtualMachineError must propagate, not be swallowed")
        } catch (caught: OutOfMemoryError) {
            assertEquals("jvm fault", caught.message)
        }
    }

    @Test
    fun policyClassificationMatchesBoundaryContract() {
        assertTrue(FatalErrorPolicy.mustPropagate(CancellationException("cancelled")))
        assertTrue(FatalErrorPolicy.mustPropagate(StackOverflowError()))
        assertFalse(FatalErrorPolicy.mustPropagate(UnsatisfiedLinkError("missing")))
        assertFalse(FatalErrorPolicy.mustPropagate(IllegalArgumentException("bad config")))
    }
}
