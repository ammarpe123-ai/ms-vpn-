package ir.customer.vpn.api

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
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
            """{"session_id":"AbCdEf0123456789_-AbCdEf0123456789_-AbCdEf0","remaining_seconds":5400}"""
        )
        assertEquals("AbCdEf0123456789_-AbCdEf0123456789_-AbCdEf0", session.sessionId)
        assertEquals(5400L, session.remainingSeconds)
    }

    @Test
    fun acceptsLegacySha256SessionIds() {
        val legacyId = "a".repeat(64)
        val session = ServerApi.parseTrialSession(
            """{"session_id":"$legacyId","remaining_seconds":1200}"""
        )
        assertEquals(legacyId, session.sessionId)
        assertTrue(ServerApi.isValidSessionId(legacyId))
    }

    @Test
    fun rejectsSessionIdsOutsideBackendFormats() {
        // 43 characters is a valid token_urlsafe(32) length; an illegal
        // character in that position must still be rejected.
        listOf("a".repeat(32), "z".repeat(42) + "!", "a".repeat(65), "token/with/slash").forEach { id ->
            assertFalse(ServerApi.isValidSessionId(id))
        }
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
    fun rejectsNonPositiveNetworkTimeouts() {
        assertTrue(runCatching {
            ServerApi("https://example.test", "token", connectTimeoutMs = 0)
        }.isFailure)
        assertTrue(runCatching {
            ServerApi("https://example.test", "token", readTimeoutMs = -1)
        }.isFailure)
    }

    @Test
    fun rejectsExcessivelyLongApiBaseUrl() {
        val value = "https://example.test/" + "a".repeat(2100)
        assertTrue(runCatching { ServerApi.validateBaseUrl(value) }.isFailure)
    }
    @Test
    fun parsesAccountStatusWithoutSubscription() {
        val status = ServerApi.parseAccountStatus(
            """{"subscription_active":false,"subscription_expires_at":null,"free_seconds_remaining":4800,"free_limit_seconds":5400,"active_session":false,"remaining_seconds":4800,"server_time":1765000000}"""
        )
        assertFalse(status.subscriptionActive)
        assertNull(status.subscriptionExpiresAt)
        assertEquals(4800L, status.freeSecondsRemaining)
        assertEquals(5400L, status.freeLimitSeconds)
        assertFalse(status.activeSession)
        assertEquals(4800L, status.remainingSeconds)
        assertEquals(1765000000L, status.serverTime)
    }

    @Test
    fun parsesAccountStatusWithSubscriptionExpiry() {
        val status = ServerApi.parseAccountStatus(
            """{"subscription_active":true,"subscription_expires_at":1765003600,"free_seconds_remaining":5400,"free_limit_seconds":5400,"active_session":true,"remaining_seconds":5400,"server_time":1765000000}"""
        )
        assertTrue(status.subscriptionActive)
        assertEquals(1765003600L, status.subscriptionExpiresAt)
        assertTrue(status.activeSession)
        assertEquals(5400L, status.remainingSeconds)
    }

    @Test
    fun rejectsAccountStatusOutsideServerLimits() {
        val invalid = listOf(
            """{"subscription_active":false,"subscription_expires_at":null,"free_seconds_remaining":5401,"free_limit_seconds":5400,"active_session":false,"remaining_seconds":5400,"server_time":1765000000}""",
            """{"subscription_active":false,"subscription_expires_at":null,"free_seconds_remaining":0,"free_limit_seconds":0,"active_session":false,"remaining_seconds":0,"server_time":1765000000}""",
            """{"subscription_active":false,"subscription_expires_at":null,"free_seconds_remaining":0,"free_limit_seconds":5400,"active_session":false,"remaining_seconds":5401,"server_time":1765000000}""",
            """{"subscription_active":false,"subscription_expires_at":-1,"free_seconds_remaining":0,"free_limit_seconds":5400,"active_session":false,"remaining_seconds":0,"server_time":1765000000}""",
            """{"subscription_active":false,"subscription_expires_at":null,"free_seconds_remaining":0,"free_limit_seconds":5400,"active_session":false,"remaining_seconds":0,"server_time":0}"""
        )
        invalid.forEach { json ->
            assertTrue(runCatching { ServerApi.parseAccountStatus(json) }.isFailure)
        }
    }

}
