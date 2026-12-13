package ir.customer.vpn.config

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SubscriptionFetcherTest {
    @Test
    fun malformedSubscriptionUrlDoesNotEchoTheBearerValue() = runBlocking {
        val error = runCatching {
            SubscriptionFetcher().fetch("not-a-url secret-token-value")
        }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
        assertFalse(error?.message.orEmpty().contains("secret-token-value"))
    }

    @Test
    fun rejectsPlainHttpBeforeConnecting() = runBlocking {
        val error = runCatching {
            SubscriptionFetcher().fetch("http://example.test/secret-token")
        }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
        assertFalse(error?.message.orEmpty().contains("secret-token"))
    }
}
