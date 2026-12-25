package ir.customer.vpn.api

import java.io.ByteArrayInputStream
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectivityProbeTest {
    @Test
    fun acceptsOnlyExplicitReachableTrue() {
        assertTrue(ConnectivityProbe.parsesReachable("""{"reachable":true}"""))
        assertFalse(ConnectivityProbe.parsesReachable("""{"reachable":false}"""))
        assertFalse(ConnectivityProbe.parsesReachable("""{"status":"ok"}"""))
        assertFalse(ConnectivityProbe.parsesReachable("""{"reachable":"true"}"""))
        assertFalse(ConnectivityProbe.parsesReachable("not json"))
        assertFalse(ConnectivityProbe.parsesReachable(null))
    }

    @Test
    fun rejectsOversizedBodies() {
        val oversized = """{"reachable":true,"pad":"${"a".repeat(600)}"}"""
        assertFalse(ConnectivityProbe.parsesReachable(oversized))
    }

    @Test
    fun boundedReadStopsAtTheCap() {
        val payload = "a".repeat(200)
        assertEquals(payload, ConnectivityProbe.readBounded(ByteArrayInputStream(payload.toByteArray()), 512))
        assertNull(ConnectivityProbe.readBounded(ByteArrayInputStream(payload.toByteArray()), 100))
    }

    @Test
    fun probeRequiresHttpsBaseUrl() {
        val error = runCatching {
            runBlocking { ConnectivityProbe("http://example.test", "token").probe() }
        }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
    }

    @Test
    fun probePathTargetsTheLivenessEndpoint() {
        assertEquals("/v1/connectivity/probe", ConnectivityProbe.PROBE_PATH)
    }
}
