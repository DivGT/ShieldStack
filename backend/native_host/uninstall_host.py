#!/usr/bin/env python3
"""
ShieldStack Guard - Native Messaging Host Uninstaller
Stops the backend and cleans up Windows Registry entries for Chrome, Edge, and Chromium.
"""

import os
import sys
import winreg
from pathlib import Path

HOST_NAME = "com.shieldstack.guard"
NATIVE_HOST_DIR = Path(__file__).resolve().parent
BACKEND_DIR = NATIVE_HOST_DIR.parent
PID_FILE = BACKEND_DIR / "shieldstack.pid"
TOKEN_FILE = BACKEND_DIR / ".shieldstack.token"
LOCK_FILE = BACKEND_DIR / ".startup.lock"

REGISTRY_TARGETS = [
    r"Software\Google\Chrome\NativeMessagingHosts",
    r"Software\Microsoft\Edge\NativeMessagingHosts",
    r"Software\Chromium\NativeMessagingHosts"
]


def uninstall():
    print("=" * 70)
    print(" ShieldStack Guard - Native Messaging Host Uninstaller")
    print("=" * 70)

    # 1. Stop backend if running
    try:
        from shieldstack_host import stop_backend
        print("[*] Checking backend status...")
        stop_res = stop_backend()
        print(f"[+] Backend status: {stop_res.get('status')}")
    except Exception as e:
        print(f"[-] Could not stop backend directly: {e}")

    # 2. Clean registry keys
    removed_count = 0
    for subkey in REGISTRY_TARGETS:
        full_key_path = f"{subkey}\\{HOST_NAME}"
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, full_key_path)
            print(f"[+] Removed HKCU\\{full_key_path}")
            removed_count += 1
        except FileNotFoundError:
            pass
        except Exception as e:
            print(f"[-] Warning removing HKCU\\{full_key_path}: {e}")

    # 3. Clean runtime files
    for f in [PID_FILE, TOKEN_FILE, LOCK_FILE]:
        try:
            if f.exists():
                f.unlink(missing_ok=True)
                print(f"[+] Removed runtime file: {f.name}")
        except Exception:
            pass

    print("-" * 70)
    print("[SUCCESS] ShieldStack Native Messaging Host uninstalled cleanly.")
    print("=" * 70)


if __name__ == "__main__":
    uninstall()
