package com.plugin.vpnservice;

import androidx.annotation.Keep;

/** Entry points in the GUI's libapp_lib.so, called on the VPN service thread. */
@Keep
final class AndroidTunLifecycle {
    private AndroidTunLifecycle() {}

    static native boolean register(long high, long low, int fd);
    static native void revoke(long high, long low);
}
