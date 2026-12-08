#!/usr/bin/env python3
"""
ShieldStack Guard - Native Messaging Host Installer
Registers the Native Messaging Host for Google Chrome, Microsoft Edge, and Chromium browsers on Windows.
Auto-detects installed extension IDs or accepts a manual extension ID.
"""

import glob
import json
import os
import sys
import winreg
from pathlib import Path

HOST_NAME = "com.shieldstack.guard"
NATIVE_HOST_DIR = Path(__file__).resolve().parent
BAT_PATH = NATIVE_HOST_DIR / "shieldstack_host.bat"
MANIFEST_PATH = NATIVE_HOST_DIR / f"{HOST_NAME}.json"
DEFAULT_EXTENSION_ID = "pkedfcbnndmpcjdelcmapgbamiobbgkm"

REGISTRY_TARGETS = [
    r"Software\Google\Chrome\NativeMessagingHosts",
    r"Software\Microsoft\Edge\NativeMessagingHosts",
    r"Software\Chromium\NativeMessagingHosts"
]


def auto_detect_extension_ids():
    """Scans Chromium-based browser profiles to find installed ShieldStack extension IDs."""
    found_ids = []
    patterns = [
        os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\User Data\*\Secure Preferences"),
        os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\User Data\*\Preferences"),
        os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Edge\User Data\*\Secure Preferences"),
        os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Edge\User Data\*\Preferences"),
        os.path.expandvars(r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\*\Secure Preferences"),
        os.path.expandvars(r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\*\Preferences"),
    ]

    for pattern in patterns:
        for pref_file in glob.glob(pattern):
            try:
                with open(pref_file, "r", encoding="utf-8", errors="ignore") as f:
                    data = json.load(f)
                    settings = data.get("extensions", {}).get("settings", {})
                    for ext_id, ext_data in settings.items():
                        path_str = str(ext_data.get("path", ""))
                        manifest_name = ext_data.get("manifest", {}).get("name", "")
                        if "ShieldStack" in path_str or "ShieldStack" in manifest_name:
                            found_ids.append(ext_id)
            except Exception:
                pass

    return list(dict.fromkeys(found_ids))


def install(custom_id: str = None):
    print("=" * 70)
    print(" ShieldStack Guard - Native Messaging Host Installer")
    print("=" * 70)

    # 1. Determine allowed extension origins
    detected = auto_detect_extension_ids()
    allowed_ids = []
    if custom_id:
        allowed_ids.append(custom_id.strip())
    allowed_ids.extend(detected)
    if DEFAULT_EXTENSION_ID not in allowed_ids:
        allowed_ids.append(DEFAULT_EXTENSION_ID)
    allowed_ids = list(dict.fromkeys(allowed_ids))

    print(f"[*] Native Host Executable : {BAT_PATH}")
    print(f"[*] Native Host Manifest   : {MANIFEST_PATH}")
    print(f"[*] Registered Extension IDs: {allowed_ids}")

    # 2. Update Manifest File
    manifest_data = {
        "name": HOST_NAME,
        "description": "ShieldStack Guard Native Messaging Host",
        "path": str(BAT_PATH.resolve()),
        "type": "stdio",
        "allowed_origins": [f"chrome-extension://{eid}/" for eid in allowed_ids]
    }

    with open(MANIFEST_PATH, "w", encoding="utf-8") as f:
        json.dump(manifest_data, f, indent=2)
    print("[+] Updated manifest JSON with absolute path and allowed origins.")

    # 3. Register in Windows Registry (HKCU)
    registered_count = 0
    for subkey in REGISTRY_TARGETS:
        full_key_path = f"{subkey}\\{HOST_NAME}"
        try:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, full_key_path) as key:
                winreg.SetValueEx(key, "", 0, winreg.REG_SZ, str(MANIFEST_PATH.resolve()))
            print(f"[+] Registered in HKCU\\{full_key_path}")
            registered_count += 1
        except Exception as e:
            print(f"[-] Warning: Failed to register HKCU\\{full_key_path}: {e}")

    # 4. Verify Registration
    print("-" * 70)
    if registered_count > 0:
        print("[SUCCESS] ShieldStack Native Messaging Host installed successfully!")
        print("          The extension can now automatically launch and supervise the backend.")
    else:
        print("[ERROR] Could not write registry keys.")
        sys.exit(1)
    print("=" * 70)


if __name__ == "__main__":
    arg_id = sys.argv[1] if len(sys.argv) > 1 else None
    install(arg_id)
