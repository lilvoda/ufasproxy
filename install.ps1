param(
    [switch]$StartAgent
)

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

Write-Host "[*] Installing ufasproxy CLIENT checker prerequisites (Windows)..."

# [1/4] Python 3.10+
$PyCmd = $null
if (Get-Command py -ErrorAction SilentlyContinue) {
    $ok = & py -3 -c "import sys; print(int(sys.version_info >= (3, 10)))" 2>$null
    if ($ok -eq "1") { $PyCmd = @("py", "-3") }
}
if (-not $PyCmd) {
    foreach ($c in @("python", "python3")) {
        if (Get-Command $c -ErrorAction SilentlyContinue) {
            $ok = & $c -c "import sys; print(int(sys.version_info >= (3, 10)))" 2>$null
            if ($ok -eq "1") { $PyCmd = @($c); break }
        }
    }
}
if (-not $PyCmd) {
    Write-Error "Python 3.10+ not found. Install with: winget install Python.Python.3.12"
    exit 1
}

# [2/4] .venv_win + packages
$VenvDir = Join-Path $ScriptDir ".venv_win"
$Vpy = Join-Path $VenvDir "Scripts\python.exe"
if (-not (Test-Path $Vpy)) {
    Write-Host "[1/4] Creating .venv_win..."
    if ($PyCmd.Count -gt 1) { & $PyCmd[0] $PyCmd[1] -m venv $VenvDir } else { & $PyCmd[0] -m venv $VenvDir }
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "[2/4] Installing Python dependencies..."
& $Vpy -m pip install --upgrade pip setuptools wheel
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $Vpy -m pip install -r (Join-Path $ScriptDir "requirements.txt") "websockets>=13.0"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# [3/4] CloakBrowser binary (reuse ~/.cloakbrowser if present)
Write-Host "[3/4] Checking CloakBrowser binary..."
$UserCb = Join-Path $env:USERPROFILE ".cloakbrowser"
if (Test-Path $UserCb) {
    $env:CLOAKBROWSER_CACHE_DIR = $UserCb
} else {
    $env:CLOAKBROWSER_CACHE_DIR = Join-Path $ScriptDir ".cloak_old_cache"
}
& $Vpy -c "from cloakbrowser.download import ensure_binary; print('[*] CloakBrowser binary:', ensure_binary(license_key=None))"

# [4/4] Self-test
Write-Host "[4/4] Running old_browser_vpn.py --selftest..."
& $Vpy (Join-Path $ScriptDir "old_browser_vpn.py") --selftest
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if ($env:UFASPROXY_URL) {
    $TokLines = @("UFASPROXY_URL=$($env:UFASPROXY_URL)")
    if ($env:UFASPROXY_TOKEN) { $TokLines += "UFASPROXY_TOKEN=$($env:UFASPROXY_TOKEN)" }
    [System.IO.File]::WriteAllText((Join-Path $ScriptDir "token.env"), ($TokLines -join "`n") + "`n", $Utf8NoBom)
}

$StateDir = Join-Path $ScriptDir ".agent_state"
$EnvFile = Join-Path $StateDir "agent.env"
if ($env:INDUK_URL -and $env:AGENT_TOKEN) {
    New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
    $Vid = if ($env:VPS_ID) { $env:VPS_ID } else { $env:COMPUTERNAME.ToLower() }
    $EnvLines = @(
        "VPS_ID=$Vid",
        "INDUK_URL=$($env:INDUK_URL)",
        "AGENT_TOKEN=$($env:AGENT_TOKEN)",
        "WORK_DIR=$ScriptDir",
        "ENV_FILE=$EnvFile"
    )
    if ($env:INDUK_POINTER_URL) { $EnvLines += "INDUK_POINTER_URL=$($env:INDUK_POINTER_URL)" }
    if ($env:UFASPROXY_URL) { $EnvLines += "UFASPROXY_URL=$($env:UFASPROXY_URL)" }
    if ($env:UFASPROXY_TOKEN) { $EnvLines += "UFASPROXY_TOKEN=$($env:UFASPROXY_TOKEN)" }
    [System.IO.File]::WriteAllText($EnvFile, ($EnvLines -join "`n") + "`n", $Utf8NoBom)
    try {
        $Me = (& whoami).Trim()
        if ($Me) { & icacls $EnvFile /inheritance:r /grant:r "${Me}:(R,W)" | Out-Null }
    } catch {}
}

$Launcher = Join-Path $ScriptDir "start-agent.cmd"
$CmdBody = "@echo off`r`ncd /d `"%~dp0`"`r`n`"%~dp0.venv_win\Scripts\python.exe`" `"%~dp0agent.py`"`r`n"
[System.IO.File]::WriteAllText($Launcher, $CmdBody, $Utf8NoBom)

Write-Host ""
Write-Host "[OK] ufasproxy Windows CLIENT ready!"
Write-Host "  Manual checker : .\.venv_win\Scripts\python.exe old_browser_vpn.py"
Write-Host "  Induk agent    : .\start-agent.cmd"

if ($StartAgent -and (Test-Path $EnvFile)) {
    Write-Host "[*] Starting Induk worker agent..."
    & $Vpy (Join-Path $ScriptDir "agent.py")
}
