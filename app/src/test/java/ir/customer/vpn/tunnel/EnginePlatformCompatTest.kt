package ir.customer.vpn.tunnel

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EnginePlatformCompatTest {
    @Test
    fun androidStackWorkaroundStartsAtApi28() {
        assertFalse(shouldFixAndroidStack(27))
        assertTrue(shouldFixAndroidStack(28))
    }

    @Test
    fun specialUseForegroundTypeStartsAtApi34() {
        assertFalse(usesSpecialUseForegroundType(33))
        assertTrue(usesSpecialUseForegroundType(34))
    }
}
