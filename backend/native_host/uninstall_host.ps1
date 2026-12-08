# ShieldStack Guard - Native Messaging Host Uninstaller (PowerShell)
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BackendDir = Resolve-Path (Join-Path $ScriptDir "..")
$PythonExe = Join-Path $BackendDir "venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    $PythonExe = Join-Path $BackendDir ".venv\Scripts\python.exe"
}
if (-not (Test-Path $PythonExe)) {
    $PythonExe = "python.exe"
}

$UninstallScript = Join-Path $ScriptDir "uninstall_host.py"
& $PythonExe $UninstallScript $args
