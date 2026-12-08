#!/usr/bin/env python3
"""
ShieldStack Guard - Chrome Native Messaging Host
Enables secure, on-demand backend lifecycle management directly from the browser extension.
Implements the Chrome Native Messaging protocol (32-bit length-prefixed JSON stdio).
Also supports standalone CLI mode for testing and diagnostics.
"""

import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

# Paths
NATIVE_HOST_DIR = Path(__file__).resolve().parent
BACKEND_DIR = NATIVE_HOST_DIR.parent
PID_FILE = BACKEND_DIR / "shieldstack.pid"
TOKEN_FILE = BACKEND_DIR / ".shieldstack.token"
LOG_FILE = BACKEND_DIR / "shieldstack_backend.log"
LOCK_FILE = BACKEND_DIR / ".startup.lock"

# Process creation flags for Windows
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_NO_WINDOW = 0x08000000


def log_debug(msg: str):
    try:
        with open(BACKEND_DIR / "native_host.log", "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
    except Exception:
        pass


def read_message():
    """Reads a message from stdin with a 32-bit little-endian length prefix."""
    try:
        raw_length = sys.stdin.buffer.read(4)
        if len(raw_length) < 4:
            return None
        message_length = struct.unpack("<I", raw_length)[0]
        raw_data = sys.stdin.buffer.read(message_length)
        if len(raw_data) < message_length:
            return None
        return json.loads(raw_data.decode("utf-8"))
    except Exception as e:
        log_debug(f"read_message error: {e}")
        return None


def send_message(message_content):
    """Sends a message to stdout with a 32-bit little-endian length prefix."""
    try:
        encoded_content = json.dumps(message_content).encode("utf-8")
        encoded_length = struct.pack("<I", len(encoded_content))
        sys.stdout.buffer.write(encoded_length)
        sys.stdout.buffer.write(encoded_content)
        sys.stdout.buffer.flush()
    except Exception as e:
        log_debug(f"send_message error: {e}")


def is_port_in_use(host: str = "127.0.0.1", port: int = 5000) -> bool:
    """Checks if a TCP port is actively listening."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def probe_health(host: str = "127.0.0.1", port: int = 5000, timeout: float = 1.0):
    """Probes the ShieldStack health endpoint."""
    url = f"http://{host}:{port}/health"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "ShieldStack-NativeHost/2.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8"))
                if data.get("project") == "ShieldStack Guard" and data.get("status") == "healthy":
                    return True, data
            return False, {"error": f"Unexpected response status {resp.status}"}
    except Exception as e:
        return False, {"error": str(e)}


def find_python_interpreter() -> Path:
    """Finds a viable Python interpreter for the backend."""
    candidates = [
        BACKEND_DIR / ".venv" / "Scripts" / "python.exe",
        BACKEND_DIR / "venv" / "Scripts" / "python.exe",
        Path(sys.executable),
    ]

    for candidate in candidates:
        if candidate.is_file():
            # Verify it can import flask
            try:
                res = subprocess.run(
                    [str(candidate), "-c", "import flask, flask_cors; print('OK')"],
                    capture_output=True,
                    text=True,
                    timeout=3
                )
                if "OK" in res.stdout:
                    return candidate
            except Exception:
                continue

    # Try system python
    try:
        res = subprocess.run(
            ["python", "-c", "import flask, flask_cors; print('OK')"],
            capture_output=True,
            text=True,
            timeout=3
        )
        if "OK" in res.stdout:
            return Path("python")
    except Exception:
        pass

    return None


def get_port_owner_pid(port: int = 5000):
    """Attempts to discover which PID is listening on the port (Windows)."""
    try:
        res = subprocess.run(
            ["netstat", "-ano", "-p", "tcp"],
            capture_output=True,
            text=True,
            timeout=2
        )
        for line in res.stdout.splitlines():
            if f":{port}" in line and "LISTENING" in line:
                parts = line.strip().split()
                return int(parts[-1])
    except Exception:
        pass
    return None


def start_backend():
    """Starts the ShieldStack backend server idempotently."""
    host = os.environ.get("SHIELDSTACK_HOST", "127.0.0.1")
    port = int(os.environ.get("SHIELDSTACK_PORT", 5000))

    # 1. Check if already running and healthy
    is_running, health_data = probe_health(host, port, timeout=1.0)
    if is_running and health_data.get("ready"):
        return {
            "success": True,
            "status": "already_running",
            "message": "ShieldStack backend is already running and ready",
            "host": host,
            "port": port,
            "pid": health_data.get("pid"),
            "health": health_data
        }

    # 2. Check for port conflict
    if is_port_in_use(host, port):
        # Port is open but /health didn't return valid ShieldStack data
        owner_pid = get_port_owner_pid(port)
        return {
            "success": False,
            "error": "PORT_CONFLICT",
            "message": f"Port {port} is occupied by another process (PID: {owner_pid or 'unknown'}). "
                       "ShieldStack will not terminate unrelated processes.",
            "port": port,
            "conflicting_pid": owner_pid
        }

    # 3. Startup lock to prevent race conditions from concurrent triggers
    now = time.time()
    if LOCK_FILE.exists():
        try:
            lock_time = float(LOCK_FILE.read_text(encoding="utf-8").strip())
            if now - lock_time < 8.0:
                # Another startup is in progress, wait briefly for it
                for _ in range(20):
                    time.sleep(0.3)
                    is_up, h_data = probe_health(host, port, timeout=0.5)
                    if is_up and h_data.get("ready"):
                        return {
                            "success": True,
                            "status": "already_running",
                            "message": "Connected to newly started backend",
                            "host": host,
                            "port": port,
                            "pid": h_data.get("pid"),
                            "health": h_data
                        }
        except Exception:
            pass

    # Acquire lock
    try:
        LOCK_FILE.write_text(str(now), encoding="utf-8")
    except Exception:
        pass

    try:
        # 4. Locate valid python interpreter
        python_exe = find_python_interpreter()
        if not python_exe:
            return {
                "success": False,
                "error": "PYTHON_ENVIRONMENT_ERROR",
                "message": "Valid Python environment with Flask and flask-cors could not be found. "
                           "Please verify the backend virtual environment is installed."
            }

        app_script = BACKEND_DIR / "app.py"
        if not app_script.exists():
            return {
                "success": False,
                "error": "APP_SCRIPT_NOT_FOUND",
                "message": f"Backend entry point '{app_script}' not found."
            }

        # 5. Launch detached process
        log_handle = open(LOG_FILE, "a", encoding="utf-8")
        log_handle.write(f"\n--- ShieldStack Backend Starting [{time.strftime('%Y-%m-%d %H:%M:%S')}] ---\n")
        log_handle.flush()

        env = dict(os.environ)
        env["SHIELDSTACK_HOST"] = host
        env["SHIELDSTACK_PORT"] = str(port)
        env["SHIELDSTACK_DEBUG"] = "0"

        flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW if os.name == "nt" else 0

        proc = subprocess.Popen(
            [str(python_exe), str(app_script)],
            cwd=str(BACKEND_DIR),
            stdin=subprocess.DEVNULL,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            env=env,
            creationflags=flags,
            close_fds=(os.name != "nt")
        )

        try:
            PID_FILE.write_text(str(proc.pid), encoding="utf-8")
        except Exception:
            pass

        log_debug(f"Spawned backend PID {proc.pid}")

        # 6. Poll readiness with timeout (10 seconds)
        t_start = time.time()
        timeout = 10.0
        while time.time() - t_start < timeout:
            # Check if process died
            if proc.poll() is not None:
                log_handle.close()
                log_tail = ""
                try:
                    lines = LOG_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()
                    log_tail = "\n".join(lines[-15:])
                except Exception:
                    pass
                return {
                    "success": False,
                    "error": "PROCESS_EXITED",
                    "message": f"Backend process exited prematurely with code {proc.returncode}.",
                    "diagnostics": log_tail
                }

            is_up, h_data = probe_health(host, port, timeout=0.5)
            if is_up and h_data.get("ready"):
                log_handle.close()
                return {
                    "success": True,
                    "status": "started",
                    "message": "ShieldStack backend started and ready",
                    "host": host,
                    "port": port,
                    "pid": proc.pid,
                    "startup_time_ms": round((time.time() - t_start) * 1000, 1),
                    "health": h_data
                }

            time.sleep(0.25)

        log_handle.close()
        return {
            "success": False,
            "error": "STARTUP_TIMEOUT",
            "message": f"Backend started (PID {proc.pid}) but did not respond to /health readiness check within {timeout}s.",
            "pid": proc.pid
        }
    finally:
        try:
            if LOCK_FILE.exists():
                LOCK_FILE.unlink(missing_ok=True)
        except Exception:
            pass


def stop_backend():
    """Stops the ShieldStack backend cleanly."""
    host = os.environ.get("SHIELDSTACK_HOST", "127.0.0.1")
    port = int(os.environ.get("SHIELDSTACK_PORT", 5000))

    is_running, health_data = probe_health(host, port, timeout=0.8)
    if not is_running:
        # Also clean stale PID file if present
        try:
            if PID_FILE.exists():
                PID_FILE.unlink(missing_ok=True)
        except Exception:
            pass
        return {
            "success": True,
            "status": "already_stopped",
            "message": "Backend was already offline"
        }

    # Verify that the process on this port is indeed ShieldStack Guard
    if health_data.get("project") != "ShieldStack Guard":
        return {
            "success": False,
            "error": "REFUSED_STOP_UNRELATED",
            "message": f"Service on port {port} is not recognized as ShieldStack Guard."
        }

    target_pid = health_data.get("pid")

    # Try graceful shutdown via /shutdown endpoint
    token = None
    if TOKEN_FILE.exists():
        try:
            token = TOKEN_FILE.read_text(encoding="utf-8").strip()
        except Exception:
            pass

    shutdown_ok = False
    if token:
        try:
            req = urllib.request.Request(
                f"http://{host}:{port}/shutdown",
                data=b"{}",
                headers={
                    "Content-Type": "application/json",
                    "X-ShieldStack-Token": token
                },
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                if resp.status == 200:
                    shutdown_ok = True
        except Exception:
            pass

    # Wait for port to clear
    for _ in range(15):
        time.sleep(0.2)
        if not is_port_in_use(host, port):
            break

    # If still running and PID matches, terminate
    if is_port_in_use(host, port) and target_pid:
        try:
            if os.name == "nt":
                subprocess.run(["taskkill", "/F", "/PID", str(target_pid)], capture_output=True, timeout=2)
            else:
                os.kill(target_pid, 9)
        except Exception as e:
            log_debug(f"taskkill error: {e}")

    try:
        if PID_FILE.exists():
            PID_FILE.unlink(missing_ok=True)
    except Exception:
        pass

    return {
        "success": True,
        "status": "stopped",
        "message": "ShieldStack backend stopped successfully",
        "graceful": shutdown_ok
    }


def get_status():
    """Returns current status and health of the backend."""
    host = os.environ.get("SHIELDSTACK_HOST", "127.0.0.1")
    port = int(os.environ.get("SHIELDSTACK_PORT", 5000))

    is_running, health_data = probe_health(host, port, timeout=0.8)
    pid_in_file = None
    if PID_FILE.exists():
        try:
            pid_in_file = int(PID_FILE.read_text(encoding="utf-8").strip())
        except Exception:
            pass

    return {
        "success": True,
        "running": is_running,
        "ready": bool(is_running and health_data.get("ready")),
        "host": host,
        "port": port,
        "pid": health_data.get("pid") if is_running else pid_in_file,
        "health": health_data if is_running else None
    }


def get_diagnostics():
    """Generates detailed diagnostic information for troubleshooting."""
    host = os.environ.get("SHIELDSTACK_HOST", "127.0.0.1")
    port = int(os.environ.get("SHIELDSTACK_PORT", 5000))

    is_running, health_data = probe_health(host, port, timeout=0.8)
    port_busy = is_port_in_use(host, port)
    py_interpreter = find_python_interpreter()

    log_tail = []
    if LOG_FILE.exists():
        try:
            log_tail = LOG_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()[-10:]
        except Exception:
            pass

    return {
        "success": True,
        "os": os.name,
        "python_interpreter": str(py_interpreter) if py_interpreter else "NOT_FOUND",
        "backend_dir": str(BACKEND_DIR),
        "port": port,
        "port_in_use": port_busy,
        "port_owner_pid": get_port_owner_pid(port) if port_busy else None,
        "backend_healthy": is_running,
        "health_data": health_data,
        "pid_file_exists": PID_FILE.exists(),
        "log_file_tail": log_tail
    }


def handle_command(msg):
    """Dispatches a command object received from the extension or CLI."""
    if not isinstance(msg, dict):
        return {"success": False, "error": "INVALID_MESSAGE", "message": "Expected JSON object"}

    command = msg.get("command") or msg.get("type") or "status"

    if command == "ping":
        return {"success": True, "status": "pong", "version": "2.0.0"}
    elif command in ("start", "ensureBackend"):
        return start_backend()
    elif command in ("stop", "stopBackend"):
        return stop_backend()
    elif command == "restart":
        stop_backend()
        time.sleep(0.5)
        return start_backend()
    elif command in ("status", "health"):
        return get_status()
    elif command == "diagnostics":
        return get_diagnostics()
    else:
        return {"success": False, "error": "UNKNOWN_COMMAND", "command": command}


def run_native_messaging_loop():
    """Main loop for Chrome Native Messaging protocol over stdio."""
    log_debug("Native host session started")
    while True:
        msg = read_message()
        if msg is None:
            # EOF or stdin closed by browser
            log_debug("Native host session ending (EOF)")
            break
        response = handle_command(msg)
        send_message(response)


if __name__ == "__main__":
    # If run with command line arguments (e.g. `python shieldstack_host.py start`), run CLI mode
    if len(sys.argv) > 1:
        cmd_arg = sys.argv[1].lower().replace("--", "")
        result = handle_command({"command": cmd_arg})
        print(json.dumps(result, indent=2))
    else:
        run_native_messaging_loop()
