<#
.SYNOPSIS
    Starts the local My Windows Link Agent in the foreground (for debugging).
#>
[CmdletBinding()]
param(
    [string]$EnvFile = (Join-Path $PSScriptRoot ".env.windows")
)

$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$agentExe = Join-Path $repoRoot "dist\my-windows-link.exe"

if (-not (Test-Path $agentExe)) {
    throw "Missing $agentExe. Run '.\build.ps1 -Target windows' first."
}
if (-not (Test-Path $EnvFile)) {
    throw "Missing $EnvFile. Copy windows\.env.windows.example to windows\.env.windows first."
}

$env:ENV_FILE = $EnvFile
Write-Host "[My Windows Link] Starting Windows Agent (CUA Driver + Async PowerShell)..."
& $agentExe agent
exit $LASTEXITCODE
