package uk.prismoid.secretwallet.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val LightColors = lightColorScheme(
    primary = Color(0xFF0F4C5C),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFCDEEF5),
    onPrimaryContainer = Color(0xFF001F27),
    secondary = Color(0xFFE07A5F),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFFFDBD1),
    onSecondaryContainer = Color(0xFF3B0900),
    tertiary = Color(0xFF2A9D8F),
    onTertiary = Color(0xFFFFFFFF),
    background = Color(0xFFF6F9FA),
    onBackground = Color(0xFF171D1E),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF171D1E),
    surfaceVariant = Color(0xFFDFE6E8),
    onSurfaceVariant = Color(0xFF40484B),
    error = Color(0xFFBA1A1A),
    onError = Color(0xFFFFFFFF)
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF7CD4E8),
    onPrimary = Color(0xFF003642),
    primaryContainer = Color(0xFF004E5F),
    onPrimaryContainer = Color(0xFFCDEEF5),
    secondary = Color(0xFFFFB5A0),
    onSecondary = Color(0xFF5D1908),
    secondaryContainer = Color(0xFF7B2F1B),
    onSecondaryContainer = Color(0xFFFFDBD1),
    tertiary = Color(0xFF7ED8CB),
    onTertiary = Color(0xFF003731),
    background = Color(0xFF0F1416),
    onBackground = Color(0xFFE1E6E8),
    surface = Color(0xFF171D1F),
    onSurface = Color(0xFFE1E6E8),
    surfaceVariant = Color(0xFF283235),
    onSurfaceVariant = Color(0xFFBFC8CB),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005)
)

@Composable
fun SecretWalletTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val colorScheme = if (darkTheme) DarkColors else LightColors
    MaterialTheme(
        colorScheme = colorScheme,
        typography = Typography(),
        content = content
    )
}
