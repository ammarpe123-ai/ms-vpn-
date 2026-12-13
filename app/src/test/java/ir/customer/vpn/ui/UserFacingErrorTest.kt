package ir.customer.vpn.ui

import ir.customer.vpn.api.ApiException
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UserFacingErrorTest {
    private val secret = "Bearer secret-token https://subscription.example/private-uuid"

    @Test
    fun serverListErrorsNeverEchoRawExceptionText() {
        assertSafe(UserFacingError.forServerList(IllegalStateException(secret)))
    }

    @Test
    fun configFetchErrorsNeverEchoRawExceptionText() {
        assertSafe(UserFacingError.forConfigFetch(IllegalStateException(secret)))
    }

    @Test
    fun subscriptionErrorsNeverEchoRawExceptionText() {
        assertSafe(UserFacingError.forSubscription(IllegalArgumentException(secret)))
    }

    @Test
    fun vpnStartErrorsNeverEchoRawExceptionText() {
        assertSafe(UserFacingError.forVpnStart(IllegalStateException(secret)))
        assertSafe(UserFacingError.forVpnStart(ApiException(401, secret)))
    }

    @Test
    fun connectStartErrorsNeverEchoRawExceptionText() {
        assertSafe(UserFacingError.forConnectStart(IllegalStateException(secret)))
    }

    @Test
    fun authorizationFailuresMapToCredentialGuidance() {
        assertTrue(
            UserFacingError.forServerList(ApiException(401, secret)).contains("توکن")
        )
        assertTrue(
            UserFacingError.forConfigFetch(ApiException(403, secret)).contains("اشتراک")
        )
    }

    private fun assertSafe(message: String) {
        assertTrue(message.isNotBlank())
        assertFalse(message.contains("secret-token"))
        assertFalse(message.contains("subscription.example"))
        assertFalse(message.contains("private-uuid"))
    }
}
