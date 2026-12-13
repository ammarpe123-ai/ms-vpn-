package ir.customer.vpn.tunnel

import android.os.Build

internal fun shouldFixAndroidStack(sdkInt: Int): Boolean =
    sdkInt >= Build.VERSION_CODES.P

internal fun usesSpecialUseForegroundType(sdkInt: Int): Boolean =
    sdkInt >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE
