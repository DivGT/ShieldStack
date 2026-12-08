# ShieldStack Guard

ShieldStack Guard is a Windows-focused prototype consisting of a local Python/Flask scanning service and a Chromium browser extension. It checks text for configured sensitive-data patterns, custom blocked phrases, and prompt-injection indicators. Requests are processed by the local service; this project does not send scan text to a third-party service.

> **Prototype notice:** Pattern matching is heuristic. ShieldStack can miss sensitive content or flag harmless text. It is not a substitute for security review, data-loss prevention, or other controls, and should not be the only safeguard for credentials, regulated data, or safety-critical work.

## What it does

- Scans text entered in the extension popup and displays a risk result and sanitized text.
- Detects Indian Aadhaar numbers in grouped or uninterrupted 12-digit format and PAN identifiers, replacing them with `[AADHAAR_REDACTED]` and `[PAN_REDACTED]` markers.
- Checks supported text fields and forms on visited pages. When it detects suspicious text, it can pause submission and ask you to review the scan or redacted text.
- Lets you enable or pause page protection independently of the backend connection.
- Provides editable custom phrases, rule information, scan statistics, and local audit history.
- Runs the backend at `http://127.0.0.1:5000` by default.

The content script is not guaranteed to work on every website. Password fields are excluded; complex editors, shadow DOM, and site-specific submission flows may not be handled.

## Project layout

```text
ShieldStack/
├── backend/
│   ├── app.py
│   ├── requirements.txt
│   ├── rules/guardrail_rules.json
│   ├── benchmark_dataset.json
│   ├── test_app_api.py
│   ├── test_guardrails.py
│   └── native_host/
├── extension/
│   ├── manifest.json
│   ├── background.js
│   ├── content-script.js
│   ├── popup.html
│   ├── popup.css
│   └── popup.js
└── start_shieldstack.bat
```

Runtime files such as the audit log, custom blocklist, PID, and local shutdown token are stored under `backend/`.

## Requirements

- Windows 10 or 11
- Python 3.10 or later
- Chrome, Edge, or another Chromium browser for the extension

## Quick start

### 1. Set up Python (first run only)

Open PowerShell in the project root and run:

```powershell
py -3.13 -m venv .\backend\.venv
.\backend\.venv\Scripts\python.exe -m pip install -r .\backend\requirements.txt
```

If Python 3.13 is not installed, replace `-3.13` with an installed version (for example `-3.11`). The project requires Python 3.10 or later.

### 2. Start the backend

Choose either option:

- **One-click launcher:** Double-click `start_shieldstack.bat` in the project root. It checks whether ShieldStack is already healthy, reuses it if so, or starts the backend and waits up to 30 seconds. It requires the virtual environment and dependencies from step 1. It does not stop or replace another process using port 5000.
- **PowerShell:** From the project root, run:

  ```powershell
  .\backend\.venv\Scripts\python.exe .\backend\app.py
  ```

Keep the terminal open while using the backend. Confirm it is ready in another PowerShell window:

```powershell
Invoke-RestMethod http://127.0.0.1:5000/health
```

A healthy response includes `"status":"healthy"` and `"ready":true`. You can also open `http://127.0.0.1:5000/` for the dashboard.

### 3. Load the browser extension

1. Open `chrome://extensions` in Chrome or `edge://extensions` in Edge.
2. Turn on **Developer mode**.
3. Select **Load unpacked** and choose this project's `extension` folder.
4. Open the ShieldStack Guard popup. Its status badge checks the backend connection; use **Pause protection** or **Enable protection** to control page scanning separately.
5. To apply extension file changes, return to the extensions page and click **Reload** for ShieldStack Guard.

The popup sends backend requests through the extension service worker. Page scanning requires the extension to be enabled and protection to be on.

## Starting the backend automatically from the extension (optional)

If the backend is already running, the extension can connect without Native Messaging. To let the extension start the backend when it is offline, register the optional Native Messaging host:

1. Load the unpacked extension first.
2. Copy the extension ID shown on the extensions page.
3. From the project root, run:

   ```powershell
   .\backend\.venv\Scripts\python.exe .\backend\native_host\install_host.py YOUR_EXTENSION_ID
   ```

   Replace `YOUR_EXTENSION_ID` with the actual ID, without angle brackets.
4. Restart the backend after registration.

To unregister the host later, run:

```powershell
.\backend\.venv\Scripts\python.exe .\backend\native_host\uninstall_host.py
```

Native Messaging installation depends on the local browser and Windows registry configuration; verify it on the machine where the extension will run. If startup fails, start the backend manually or with `start_shieldstack.bat`, then retry the connection.

## Using the popup

- **Status badge:** Click it to check/reconnect to the local backend. It does not enable or pause page protection.
- **Pause protection / Enable protection:** Toggles scanning on supported web-page fields and forms. The preference is stored by the extension.
- **Scanner:** Enter or select sample text and choose **Scan prompt**. Review the risk result and sanitized output before using it elsewhere.
- **Threat Intel:** View configured rules and apply or reset custom blocked phrases.
- **Audit & Stats:** View local scan statistics and audit entries. The UI can clear the audit history.

Use synthetic or fictional text when testing. The sample scenarios are designed for testing and should not be treated as real credentials.

## Backend API

The service listens on `127.0.0.1:5000` by default.

| Route | Methods | Purpose |
|---|---|---|
| `/health` | `GET` | Readiness and runtime information |
| `/scan` | `POST` | Scan a JSON prompt |
| `/rules` | `GET` | Read configured detection rules |
| `/user-blocklist` | `GET`, `POST` | Read or update custom phrases |
| `/user-blocklist/csv` | `POST` | Import custom phrases from a CSV upload |
| `/stats` | `GET` | Read in-memory scan statistics |
| `/audit-logs` | `GET`, `DELETE` | Read or clear local audit entries |
| `/app`, `/dashboard` | `GET` | Serve the dashboard |

Scan prompts are limited to 12,000 characters; request bodies are limited to 64 KiB. For example:

```powershell
$body = @{ prompt = "Synthetic example text to scan." } | ConvertTo-Json
Invoke-RestMethod -Uri http://127.0.0.1:5000/scan -Method Post `
  -ContentType "application/json" -Body $body
```

## Tests

Run the API tests and guardrail benchmark from the project root:

```powershell
Push-Location .\backend
.\.venv\Scripts\python.exe -m unittest test_app_api
.\.venv\Scripts\python.exe test_guardrails.py
Pop-Location
```

`test_integration.py` starts and stops a backend and intentionally exercises port 5000. Run it only after confirming the port is free and no other user or process relies on the service.

## Troubleshooting

### Backend is offline or the extension cannot connect

1. Check `http://127.0.0.1:5000/health`.
2. If it does not respond, start the service using the PowerShell command or `start_shieldstack.bat`.
3. If automatic startup from the extension is desired, register Native Messaging as described above; otherwise, the extension may report that its native host is unavailable when no backend is running.
4. Reload the extension from the browser's extensions page after changing extension files.

### Port 5000 is already in use

Identify the listening process before taking action:

```powershell
Get-NetTCPConnection -LocalPort 5000 -State Listen |
  Select-Object LocalAddress, OwningProcess
```

ShieldStack's launcher intentionally does not terminate unrelated processes.

### A copied Python environment no longer works

Virtual environments can contain paths to the Python installation used to create them. Recreate the environment and reinstall the declared dependencies:

```powershell
py -3.13 -m venv .\backend\.venv
.\backend\.venv\Scripts\python.exe -m pip install -r .\backend\requirements.txt
```

## Privacy and security

- Scan requests are sent to the local backend on loopback; the project does not call an external scanning service.
- Audit entries are intended to record scan outcomes and metadata, not raw prompt text or matched sensitive samples. Avoid treating the audit digest as encryption, a signature, or tamper-proof storage.
- The service binds to loopback by default. CORS is not authentication; other software running locally may still be able to contact local services.
- The browser extension requests broad HTTP/HTTPS page access for its content script. Review and narrow these permissions before distributing the extension.
- Detection uses configured patterns and heuristics. It cannot reliably identify all sensitive data or determine malicious intent in context.

## Known limitations

- Website behavior varies; unsupported or dynamically managed fields may not be scanned as expected.
- Native Messaging auto-start and form protection have not been verified across all browsers and websites.
- This is a local prototype, not a production security boundary. Do not rely on it as the sole protection for sensitive or regulated information.

## Team Collaboration

Developed collaboratively as a Semester 5 capstone project.

- **Divyanshu Gupta** — Developer (architecture and logic)
- **Joel Koshy** — Developer (modules and libraries) ([GitHub profile](https://github.com/Joel1234-cpu))
- **Lavkush Yadav** — Frontend Developer (Chrome extension, Manifest V3) ([GitHub profile](https://github.com/La37-cell))
- **Gopal Nai** — Market Analyst
