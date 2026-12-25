package ir.customer.vpn.config

import org.junit.Assert.assertTrue
import org.junit.Test

class SubscriptionFetcherTest {
    @Test
    fun rejectsNonPositiveBodyLimit() {
        assertTrue(runCatching { SubscriptionFetcher(maxBytes = 0) }.isFailure)
        assertTrue(runCatching { SubscriptionFetcher(maxBytes = -1) }.isFailure)
    }

    @Test
    fun rejectsNonPositiveTimeouts() {
        assertTrue(runCatching { SubscriptionFetcher(connectTimeoutMs = 0) }.isFailure)
        assertTrue(runCatching { SubscriptionFetcher(readTimeoutMs = -1) }.isFailure)
    }

    @Test
    fun acceptsPositiveLimitsAndTimeouts() {
        SubscriptionFetcher(maxBytes = 1024, connectTimeoutMs = 100, readTimeoutMs = 100)
    }
}
