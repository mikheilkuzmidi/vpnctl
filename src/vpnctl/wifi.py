"""Unprivileged current-interface Wi-Fi metrics from macOS CoreWLAN."""

from __future__ import annotations

import ctypes as c
import math
import sys


def mac_wifi() -> dict:
    if sys.platform != "darwin":
        return {}
    try:
        objc = c.CDLL("/usr/lib/libobjc.A.dylib")
        framework = c.CDLL("/System/Library/Frameworks/CoreWLAN.framework/CoreWLAN")
        objc.objc_getClass.argtypes = [c.c_char_p]
        objc.objc_getClass.restype = c.c_void_p
        objc.sel_registerName.argtypes = [c.c_char_p]
        objc.sel_registerName.restype = c.c_void_p
    except (OSError, AttributeError):
        return {}

    def ask(target, selector, returns=c.c_void_p):
        if not target:
            return None
        method = c.CFUNCTYPE(returns, c.c_void_p, c.c_void_p)(("objc_msgSend", objc))
        return method(target, objc.sel_registerName(selector))

    # The command is a normal Python process, so provide the autorelease pool
    # that AppKit typically manages. Only numeric, current-link getters run.
    pool = ask(ask(objc.objc_getClass(b"NSAutoreleasePool"), b"alloc"), b"init")
    try:
        client = ask(objc.objc_getClass(b"CWWiFiClient"), b"sharedWiFiClient")
        link = ask(client, b"interface")
        channel = ask(link, b"wlanChannel")
        readings = {
            "signal_dbm": ask(link, b"rssiValue", c.c_ssize_t),
            "noise_dbm": ask(link, b"noiseMeasurement", c.c_ssize_t),
            "channel": ask(channel, b"channelNumber", c.c_ssize_t),
            "rate_mbps": ask(link, b"transmitRate", c.c_double),
        }
        values = {name: value for name, value in readings.items() if value and math.isfinite(value)}
        if "signal_dbm" in values and "noise_dbm" in values:
            values["snr_db"] = values["signal_dbm"] - values["noise_dbm"]
        return values
    finally:
        ask(pool, b"drain", None)
        del framework
