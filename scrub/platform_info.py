"""Platform identity helpers used to verify process isolation."""

from __future__ import annotations

import ctypes
import os
import sys
from ctypes import wintypes


def current_user_id() -> str:
    """Return a stable identifier for the user running this process.

    On Windows this is the SID of the process token. On POSIX it is the
    numeric uid. The identifier is safe to expose: it contains no secrets.
    """
    if os.name == "nt":
        sid = _windows_user_sid()
        if sid:
            return f"win:{sid}"
        return f"win-user:{os.environ.get('USERNAME', 'unknown')}"
    return f"uid:{os.getuid()}"


def _windows_user_sid() -> str | None:
    try:
        advapi = ctypes.windll.advapi32
        kernel = ctypes.windll.kernel32
    except (AttributeError, OSError):
        return None

    token_query = 0x0008
    token_user = 1

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    # Explicit prototypes are required on 64-bit Windows: the default
    # ctypes integer conversion truncates process and token handles.
    kernel.GetCurrentProcess.argtypes = []
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    advapi.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi.OpenProcessToken.restype = wintypes.BOOL
    advapi.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi.GetTokenInformation.restype = wintypes.BOOL
    advapi.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel.LocalFree.restype = wintypes.HLOCAL

    token = wintypes.HANDLE()
    sid_text = wintypes.LPWSTR()
    try:
        process = kernel.GetCurrentProcess()
        if not process:
            return None
        if not advapi.OpenProcessToken(process, token_query, ctypes.byref(token)):
            return None
        size = wintypes.DWORD(0)
        advapi.GetTokenInformation(token, token_user, None, 0, ctypes.byref(size))
        if size.value == 0:
            return None
        buffer = ctypes.create_string_buffer(size.value)
        if not advapi.GetTokenInformation(
            token, token_user, buffer, size, ctypes.byref(size)
        ):
            return None
        sid_and_attrs = ctypes.cast(
            buffer, ctypes.POINTER(SID_AND_ATTRIBUTES)
        ).contents
        if not advapi.ConvertSidToStringSidW(sid_and_attrs.Sid, ctypes.byref(sid_text)):
            return None
        return str(sid_text.value) if sid_text.value else None
    except (AttributeError, OSError, ValueError):
        return None
    finally:
        if sid_text:
            kernel.LocalFree(ctypes.cast(sid_text, wintypes.HLOCAL))
        if token:
            kernel.CloseHandle(token)


def same_user(first: str, second: str) -> bool:
    return bool(first) and first == second


def platform_label() -> str:
    return f"{sys.platform}/{os.name}"


__all__ = ["current_user_id", "platform_label", "same_user"]
