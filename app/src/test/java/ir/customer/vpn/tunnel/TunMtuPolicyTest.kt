package ir.customer.vpn.tunnel

import org.junit.Assert.assertEquals
import org.junit.Test

class TunMtuPolicyTest {
    @Test
    fun preservesMtuWithinMobileSafeRange() {
        assertEquals(1280, TunMtuPolicy.resolve(1280))
        assertEquals(1400, TunMtuPolicy.resolve(1400))
        assertEquals(1500, TunMtuPolicy.resolve(1500))
    }

    @Test
    fun fallsBackForMissingOrOutOfRangeMtu() {
        assertEquals(1500, TunMtuPolicy.resolve(-1))
        assertEquals(1500, TunMtuPolicy.resolve(0))
        assertEquals(1500, TunMtuPolicy.resolve(1279))
        assertEquals(1500, TunMtuPolicy.resolve(1501))
        assertEquals(1500, TunMtuPolicy.resolve(9000))
    }
}
