package ir.customer.vpn.tunnel

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression guard for the "Connect crashes" defect.
 *
 * libbox 1.14.4 maps `CommandServer.startOrReloadService(config, options)` onto a Go
 * method that dereferences the `OverrideOptions` pointer (`options.AutoRedirect`,
 * `options.IncludePackage`, `options.ExcludePackage`) without a nil check. Passing
 * `null` from Kotlin therefore aborts the whole process with a Go nil-pointer panic on
 * Connect, before a TUN or proxy connection can exist.
 *
 * The generated `OverrideOptions` is a native proxy, so it cannot be constructed on the
 * JVM and the crash cannot be reproduced in a unit test. This test guards the call site
 * that caused the regression; the instrumented tests exercise the real native path on a
 * device/emulator.
 */
class LibboxStartOptionsContractTest {
    @Test
    fun everyStartOrReloadServiceCallPassesNonNullOverrideOptions() {
        val calls = startOrReloadServiceCalls(serviceSource())
        assertTrue("expected at least one startOrReloadService call", calls.isNotEmpty())
        calls.forEach { call ->
            assertFalse(
                "startOrReloadService must never receive a null OverrideOptions: $call",
                NULL_ARGUMENT.containsMatchIn(call),
            )
            assertTrue(
                "startOrReloadService must pass OverrideOptions(): $call",
                call.contains("OverrideOptions()"),
            )
        }
    }

    @Test
    fun serviceImportsOverrideOptions() {
        assertTrue(
            "CustomerVpnService must import io.nekohasekai.libbox.OverrideOptions",
            serviceSource().contains("import io.nekohasekai.libbox.OverrideOptions"),
        )
    }

    private fun startOrReloadServiceCalls(source: String): List<String> {
        val marker = "startOrReloadService("
        val calls = ArrayList<String>()
        var index = source.indexOf(marker)
        while (index >= 0) {
            var cursor = index + marker.length
            var depth = 1
            while (cursor < source.length && depth > 0) {
                when (source[cursor]) {
                    '(' -> depth++
                    ')' -> depth--
                }
                cursor++
            }
            calls.add(source.substring(index, cursor))
            index = source.indexOf(marker, cursor)
        }
        return calls
    }

    private fun serviceSource(): String {
        val relative = "src/main/java/ir/customer/vpn/tunnel/CustomerVpnService.kt"
        val candidates = listOf(
            File(relative),
            File("app/$relative"),
            File(System.getProperty("user.dir", "."), relative),
            File(System.getProperty("user.dir", "."), "app/$relative"),
        )
        return candidates.firstOrNull { it.isFile }
            ?.readText()
            ?: error("CustomerVpnService.kt not found; tried ${candidates.map { it.absolutePath }}")
    }

    private companion object {
        val NULL_ARGUMENT = Regex(""",\s*null\s*\)""")
    }
}
