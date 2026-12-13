package ir.customer.vpn.tunnel

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CoreStopTargetTest {
    private class FakeCore

    @Test
    fun stopsTheCoreInstanceTheCallbackObserved() {
        val core = FakeCore()
        assertTrue(CoreStopTarget.shouldStop(core, core))
    }

    @Test
    fun leavesANewerCoreUntouched() {
        // The stopped callback waited for the lifecycle lock while a newer
        // connect published a replacement core; tearing the replacement down
        // would end the tunnel the user just asked for.
        val stopped = FakeCore()
        val replacement = FakeCore()
        assertFalse(CoreStopTarget.shouldStop(stopped, replacement))
    }

    @Test
    fun ignoresMissingCores() {
        val core = FakeCore()
        assertFalse(CoreStopTarget.shouldStop(null, core))
        assertFalse(CoreStopTarget.shouldStop(core, null))
        assertFalse(CoreStopTarget.shouldStop(null, null))
    }
}
