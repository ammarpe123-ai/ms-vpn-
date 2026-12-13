package ir.customer.vpn.api

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ServerApiTest {
    @Test
    fun parsesServerCatalogueWithoutExposingConfigFields() {
        val servers = ServerApi.parseServerList(
            """[
                {"id":7,"name":"Edge EU","protocol":"vless","region":"EU","is_free":true,"enabled":true},
                {"id":8,"name":"Edge Asia","protocol":"trojan","region":"AS","is_free":false,"enabled":true,"config":"must-not-be-read"}
            ]"""
        )
        assertEquals(2, servers.size)
        assertEquals(7, servers[0].id)
        assertEquals("Edge EU", servers[0].name)
        assertTrue(servers[0].isFree)
        assertFalse(servers[1].isFree)
        assertEquals("trojan", servers[1].protocol)
    }

    @Test
    fun parsesServerIssuedTrialSession() {
        val session = ServerApi.parseTrialSession(
            """{"session_id":"0123456789abcdef0123456789abcdef","remaining_seconds":5400}"""
        )
        assertEquals("0123456789abcdef0123456789abcdef", session.sessionId)
        assertEquals(5400L, session.remainingSeconds)
    }

    @Test
    fun rejectsMalformedTrialSession() {
        val error = runCatching {
            ServerApi.parseTrialSession("""{"session_id":"user-controlled","remaining_seconds":5400}""")
        }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
    }

    @Test
    fun parsesHeartbeatRemainingTime() {
        val status = ServerApi.parseTrialStatus("""{"active":true,"remaining_seconds":3210}""")
        assertTrue(status.active)
        assertEquals(3210L, status.remainingSeconds)
    }

    @Test
    fun acceptsExpiredHeartbeatAsServerAuthoritativeState() {
        val status = ServerApi.parseTrialStatus(
            """{"active":false,"remaining_seconds":0}"""
        )
        assertFalse(status.active)
        assertEquals(0L, status.remainingSeconds)
    }

    @Test
    fun rejectsHeartbeatTimeOutsideServerLimit() {
        val error = runCatching {
            ServerApi.parseTrialStatus(
                """{"active":true,"remaining_seconds":5401}"""
            )
        }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
    }

    @Test
    fun rejectsMalformedServerCatalogueEntry() {
        val error = runCatching {
            ServerApi.parseServerList(
                """[{"id":-1,"name":"Bad","protocol":"vless","region":"EU"}]"""
            )
        }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
    }

    @Test
    fun rejectsNonHttpsApiAddress() {
        val error = runCatching { ServerApi.validateBaseUrl("http://example.test") }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
    }

    @Test
    fun rejectsCredentialsEmbeddedInApiUrl() {
        val error = runCatching { ServerApi.validateBaseUrl("https://user:pass@example.test") }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
    }

    @Test
    fun rejectsQueryAndFragmentInApiBaseUrl() {
        listOf(
            "https://example.test?token=secret",
            "https://example.test#section"
        ).forEach { value ->
            val error = runCatching { ServerApi.validateBaseUrl(value) }.exceptionOrNull()
            assertTrue(error is IllegalArgumentException)
        }
    }

    @Test
    fun apiExceptionExposesAuthoritativeServerStatus() {
        val unauthorized = ApiException(401, "unauthorized")
        assertTrue(unauthorized.isAuthorizationFailure)
        assertTrue(unauthorized.isTerminalSessionFailure)

        val forbidden = ApiException(403, "expired")
        assertTrue(forbidden.isAuthorizationFailure)
        assertTrue(forbidden.isTerminalSessionFailure)

        val missingSession = ApiException(404, "gone")
        assertFalse(missingSession.isAuthorizationFailure)
        assertTrue(missingSession.isTerminalSessionFailure)

        val transient = ApiException(503, "unavailable")
        assertFalse(transient.isAuthorizationFailure)
        assertFalse(transient.isTerminalSessionFailure)
    }
}
