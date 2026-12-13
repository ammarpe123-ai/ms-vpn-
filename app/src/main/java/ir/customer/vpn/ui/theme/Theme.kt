package ir.customer.vpn.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

val Night = Color(0xFF060B14)
val Panel = Color(0xFF111C2E)
val PanelRaised = Color(0xFF17253B)
val Accent = Color(0xFF4FE0B0)
val AccentDeep = Color(0xFF0F6B56)
val Muted = Color(0xFF9BAAC2)
val Danger = Color(0xFFFF6B6B)
val Warning = Color(0xFFFFB454)
val Info = Color(0xFF7FB2FF)

private val CustomerVpnColors = darkColorScheme(
    primary = Accent,
    onPrimary = Night,
    primaryContainer = AccentDeep,
    onPrimaryContainer = Color.White,
    secondary = Info,
    onSecondary = Night,
    background = Night,
    onBackground = Color.White,
    surface = Panel,
    onSurface = Color.White,
    surfaceVariant = PanelRaised,
    onSurfaceVariant = Muted,
    outline = Color(0xFF2A3A52),
    error = Danger,
    onError = Night
)

private val CustomerVpnTypography = Typography(
    headlineMedium = TextStyle(fontSize = 26.sp, fontWeight = FontWeight.Bold, lineHeight = 34.sp),
    titleLarge = TextStyle(fontSize = 20.sp, fontWeight = FontWeight.SemiBold, lineHeight = 28.sp),
    titleMedium = TextStyle(fontSize = 16.sp, fontWeight = FontWeight.SemiBold, lineHeight = 24.sp),
    bodyLarge = TextStyle(fontSize = 15.sp, lineHeight = 23.sp),
    bodyMedium = TextStyle(fontSize = 13.sp, lineHeight = 20.sp),
    labelLarge = TextStyle(fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
)

@Composable
fun CustomerVpnTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = CustomerVpnColors,
        typography = CustomerVpnTypography,
        content = content
    )
}
