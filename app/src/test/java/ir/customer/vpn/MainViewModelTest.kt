package ir.customer.vpn

import androidx.lifecycle.SavedStateHandle
import ir.customer.vpn.api.VpnServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MainViewModelTest {
    private fun server(id: Int) = VpnServer(
        id = id,
        name = "Server $id",
        protocol = "vless",
        region = "EU",
        isFree = true,
        enabled = true
    )

    @Test
    fun pendingConnectStaysInMemoryAndIsNotWrittenToSavedState() {
        val savedState = SavedStateHandle()
        val model = MainViewModel(savedState)
        model.rememberPending(
            config = "{\"inbounds\":[]}",
            apiBaseUrl = "https://api.example",
            apiToken = "token-value"
        )

        assertEquals("{\"inbounds\":[]}", model.currentPending()?.config)
        assertEquals("token-value", model.currentPending()?.apiToken)
        assertFalse(savedState.keys().any { it.contains("token", ignoreCase = true) })
        assertFalse(savedState.keys().any { it.contains("config", ignoreCase = true) })

        // A process-recreated ViewModel must not recover a customer config.
        assertNull(MainViewModel(savedState).currentPending())
    }

    @Test
    fun pendingConnectIsNullWhenNothingWasRequested() {
        assertNull(MainViewModel(SavedStateHandle()).currentPending())
    }

    @Test
    fun legacyPersistedSecretsArePurgedOnUpgrade() {
        val savedState = SavedStateHandle(
            mapOf(
                "api_token" to "legacy-token",
                "pending_config" to "{\"inbounds\":[]}",
                "pending_api_base_url" to "https://api.example",
                "pending_api_token" to "legacy-pending-token"
            )
        )

        val model = MainViewModel(savedState)

        assertEquals("", model.apiToken)
        assertNull(model.currentPending())
        assertFalse(savedState.keys().contains("api_token"))
        assertFalse(savedState.keys().contains("pending_config"))
        assertFalse(savedState.keys().contains("pending_api_base_url"))
        assertFalse(savedState.keys().contains("pending_api_token"))
    }

    @Test
    fun apiTokenIsNotPersistedWhileBaseUrlMayBeRestored() {
        val savedState = SavedStateHandle()
        MainViewModel(savedState).apply {
            updateApiBaseUrl("https://api.example")
            updateApiToken("token-value")
        }

        assertFalse(savedState.keys().contains("api_token"))
        val recreated = MainViewModel(savedState)
        assertEquals("https://api.example", recreated.apiBaseUrl)
        assertEquals("", recreated.apiToken)
    }

    @Test
    fun updatingCatalogueSelectsTheFirstServerAndKeepsAValidSelection() {
        val model = MainViewModel(SavedStateHandle())
        model.updateServers(listOf(server(1), server(2)))
        assertEquals(1, model.selectedServerId)
        assertEquals(1, model.selectedServer?.id)

        model.selectServer(2)
        model.updateServers(listOf(server(1), server(2)))
        assertEquals(2, model.selectedServerId)

        model.updateServers(listOf(server(3)))
        assertEquals(3, model.selectedServerId)
    }

    @Test
    fun changingCredentialsClearsCachedCatalogueAndSelection() {
        val model = MainViewModel(SavedStateHandle())
        model.updateServers(listOf(server(1)))
        model.updateApiToken("new-token")
        assertTrue(model.apiServers.isEmpty())
        assertNull(model.selectedServerId)
    }

    @Test
    fun selectServerIgnoresAnIdThatIsNotInTheCatalogue() {
        val model = MainViewModel(SavedStateHandle())
        model.updateServers(listOf(server(1)))
        model.selectServer(99)
        assertEquals(1, model.selectedServerId)
    }
}
