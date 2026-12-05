package com.example.ui.theme

import android.app.Activity
import android.os.Build
import android.view.View
import android.view.WindowInsetsController
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat

private val DsProLightColorScheme = lightColorScheme(
    primary = ProBlue,
    onPrimary = PureWhite,
    primaryContainer = ProBlueTint,
    onPrimaryContainer = ProBlueDark,
    secondary = CharcoalText,
    onSecondary = PureWhite,
    secondaryContainer = SectionGrey,
    onSecondaryContainer = CharcoalText,
    tertiary = SuccessEmerald,
    onTertiary = PureWhite,
    tertiaryContainer = SuccessTint,
    onTertiaryContainer = CharcoalText,
    background = PureWhite,
    onBackground = CharcoalText,
    surface = PureWhite,
    onSurface = CharcoalText,
    surfaceVariant = SectionGrey,
    onSurfaceVariant = SlateMuted,
    surfaceContainerLowest = PureWhite,
    surfaceContainerLow = SurfaceElevated,
    surfaceContainer = SectionGrey,
    surfaceContainerHigh = SectionGrey,
    surfaceContainerHighest = BorderSubtle,
    outline = BorderStrong,
    outlineVariant = BorderSubtle,
    error = ErrorRed,
    onError = PureWhite,
    errorContainer = ErrorTint,
    onErrorContainer = ErrorRed,
)

val DsProShapes = Shapes(
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(18.dp),
    extraLarge = RoundedCornerShape(24.dp),
)

@Composable
fun DsProTheme(
    content: @Composable () -> Unit,
) {
    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as? Activity)?.window
            if (window != null) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    view.isForceDarkAllowed = false
                    window.decorView.isForceDarkAllowed = false
                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
                        @Suppress("DEPRECATION")
                        window.isStatusBarContrastEnforced = false
                    }
                    window.isNavigationBarContrastEnforced = false
                }
                WindowCompat.getInsetsController(window, window.decorView).apply {
                    isAppearanceLightStatusBars = true
                    isAppearanceLightNavigationBars = true
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    val mask = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                        WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
                    window.insetsController?.setSystemBarsAppearance(mask, mask)
                } else {
                    @Suppress("DEPRECATION")
                    var vis = window.decorView.systemUiVisibility
                    @Suppress("DEPRECATION")
                    vis = vis or View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR or View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR
                    @Suppress("DEPRECATION")
                    window.decorView.systemUiVisibility = vis
                }
            }
        }
    }

    MaterialTheme(
        colorScheme = DsProLightColorScheme,
        typography = Typography,
        shapes = DsProShapes,
        content = content,
    )
}
