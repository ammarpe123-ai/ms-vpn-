package ir.customer.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

class BrandingTest {
    @Test
    fun displayLabelIsMsVpn() {
        assertEquals("MS VPN", manifestApplication().getAttributeNS(ANDROID_NS, "label"))
    }

    @Test
    fun packageIdentityIsUnchangedByTheLabelUpdate() {
        // applicationId/namespace live in Gradle, not the manifest package
        // attribute; keep both pinned so a branding edit cannot rename the app.
        assertFalse(parse(manifestFile()).documentElement.hasAttribute("package"))

        val buildFile = findProjectFile("app/build.gradle.kts").readText()
        assertEquals(1, Regex("""applicationId\s*=\s*"ir\.customer\.vpn"""").findAll(buildFile).count())
        assertEquals(1, Regex("""namespace\s*=\s*"ir\.customer\.vpn"""").findAll(buildFile).count())
    }

    private fun manifestApplication(): Element {
        return parse(manifestFile()).getElementsByTagName("application").item(0) as Element
    }

    private fun parse(file: File) = DocumentBuilderFactory.newInstance()
        .apply { isNamespaceAware = true }
        .newDocumentBuilder()
        .parse(file)

    private fun manifestFile(): File = findProjectFile("app/src/main/AndroidManifest.xml")

    private fun findProjectFile(relativePath: String): File {
        var directory: File? = File("").absoluteFile
        while (directory != null) {
            val candidate = File(directory, relativePath)
            if (candidate.isFile) return candidate
            directory = directory.parentFile
        }
        error("Could not locate $relativePath from ${File("").absolutePath}")
    }

    companion object {
        private const val ANDROID_NS = "http://schemas.android.com/apk/res/android"
    }
}
