package ir.customer.vpn.tunnel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class LifecycleGateTest {
    @Test
    fun onlyLatestIssuedCommandIsCurrent() {
        val gate = LifecycleGate()
        val connect = gate.issue()
        val disconnect = gate.issue()

        assertFalse(gate.isCurrent(connect))
        assertTrue(gate.isCurrent(disconnect))
    }

    @Test
    fun staleConnectCannotStartTunnelAfterNewerDisconnect() {
        // Reproduces out-of-order worker completion: the DISCONNECT worker runs
        // first, then the earlier CONNECT worker resumes. The stale connect must
        // not re-open the tunnel the user just closed.
        val gate = LifecycleGate()
        val connect = gate.issue()
        val disconnect = gate.issue()
        var tunnelUp = true

        if (gate.isCurrent(disconnect)) tunnelUp = false
        if (gate.isCurrent(connect)) tunnelUp = true

        assertFalse(tunnelUp)
    }

    @Test
    fun staleDisconnectCannotTearDownNewerConnect() {
        // The user reconnected after pressing disconnect. If the older
        // disconnect worker runs last, it must not tear the new tunnel down.
        val gate = LifecycleGate()
        val disconnect = gate.issue()
        val connect = gate.issue()
        var tunnelUp = false

        if (gate.isCurrent(connect)) tunnelUp = true
        if (gate.isCurrent(disconnect)) tunnelUp = false

        assertTrue(tunnelUp)
    }

    @Test
    fun invalidateSupersedesEveryPendingCommand() {
        val gate = LifecycleGate()
        val connect = gate.issue()
        val disconnect = gate.issue()
        val revoked = gate.invalidate()

        assertFalse(gate.isCurrent(connect))
        assertFalse(gate.isCurrent(disconnect))
        assertTrue(gate.isCurrent(revoked))
    }

    @Test
    fun concurrentIssueProducesMonotonicTokens() {
        val gate = LifecycleGate()
        val threads = 8
        val perThread = 500
        val pool = Executors.newFixedThreadPool(threads)
        val start = CountDownLatch(1)
        val done = CountDownLatch(threads)
        repeat(threads) {
            pool.execute {
                start.await()
                repeat(perThread) { gate.issue() }
                done.countDown()
            }
        }
        start.countDown()
        assertTrue(done.await(10, TimeUnit.SECONDS))
        pool.shutdown()

        assertEquals((threads * perThread).toLong(), gate.current())
        assertTrue(gate.isCurrent(gate.current()))
        assertFalse(gate.isCurrent(gate.current() - 1))
    }
}
