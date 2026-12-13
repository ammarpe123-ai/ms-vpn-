package ir.customer.vpn.tunnel

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TunMtuTest {
    @Test
    fun preservesMtuInsideMobileSafeRange() {
        assertEquals(1280, TunMtu.clamp(1280))
        assertEquals(1400, TunMtu.clamp(1400))
        assertEquals(1500, TunMtu.clamp(1500))
    }

    @Test
    fun clampsOutOfRangeMtuToDefault() {
        listOf(0, -1, 1279, 1501, 9000, Int.MAX_VALUE, Int.MIN_VALUE).forEach { value ->
            assertEquals("mtu=$value", TunMtu.DEFAULT, TunMtu.clamp(value))
        }
    }

    @Test
    fun clampsImportedTunInboundMtuInsideConfig() {
        val normalized = JSONObject(
            TunMtu.normalizeConfig(
                """{"inbounds":[{"type":"tun","mtu":9000}],"outbounds":[{"type":"direct"}]}"""
            )
        )
        assertEquals(
            TunMtu.DEFAULT,
            normalized.getJSONArray("inbounds").getJSONObject(0).getInt("mtu")
        )
    }

    @Test
    fun keepsSafeImportedTunMtu() {
        val normalized = JSONObject(
            TunMtu.normalizeConfig(
                """{"inbounds":[{"type":"tun","mtu":1400}],"outbounds":[{"type":"direct"}]}"""
            )
        )
        assertEquals(
            1400,
            normalized.getJSONArray("inbounds").getJSONObject(0).getInt("mtu")
        )
    }

    @Test
    fun addsDefaultMtuWhenImportedTunMtuIsMissing() {
        val normalized = JSONObject(
            TunMtu.normalizeConfig(
                """{"inbounds":[{"type":"tun"}],"outbounds":[{"type":"direct"}]}"""
            )
        )
        assertEquals(
            TunMtu.DEFAULT,
            normalized.getJSONArray("inbounds").getJSONObject(0).getInt("mtu")
        )
    }

    @Test
    fun normalizesEveryTunInboundAndLeavesOtherInboundsUntouched() {
        val normalized = JSONObject(
            TunMtu.normalizeConfig(
                """{"inbounds":[
                    {"type":"tun","tag":"tun-a","mtu":9000},
                    {"type":"mixed","tag":"mixed-in","mtu":9000},
                    {"type":"tun","tag":"tun-b","mtu":1200}
                ],"outbounds":[{"type":"direct"}]}"""
            )
        )
        val inbounds = normalized.getJSONArray("inbounds")
        assertEquals(TunMtu.DEFAULT, inbounds.getJSONObject(0).getInt("mtu"))
        assertEquals(9000, inbounds.getJSONObject(1).getInt("mtu"))
        assertEquals(TunMtu.DEFAULT, inbounds.getJSONObject(2).getInt("mtu"))
    }

    @Test
    fun returnsOriginalDocumentWhenNoTunInboundNeedsChanging() {
        val config = """{"inbounds":[{"type":"mixed"}],"outbounds":[{"type":"direct"}]}"""
        assertTrue(TunMtu.normalizeConfig(config) === config)
    }

    @Test
    fun rejectsMalformedConfigJson() {
        val result = runCatching { TunMtu.normalizeConfig("not-json") }
        assertTrue(result.isFailure)
        assertFalse(result.exceptionOrNull() is NullPointerException)
    }
}
