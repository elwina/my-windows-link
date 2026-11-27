<#
.SYNOPSIS
    Builds My Windows Link binaries for Linux amd64 (VPS gateway) and/or Windows amd64 (CLI + silent agent).
#>
[CmdletBinding()]
param(
    [ValidateSet("linux", "windows", "all")]
    [string]$Target = "all"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path (Join-Path $PSScriptRoot "dist") | Out-Null

if ($Target -eq "linux" -or $Target -eq "all") {
    Write-Host "Building Linux amd64 gateway binary -> dist/my-windows-link-linux-amd64"
    $env:CGO_ENABLED = "0"
    $env:GOOS = "linux"
    $env:GOARCH = "amd64"
    go build -trimpath -ldflags="-s -w" -o (Join-Path $PSScriptRoot "dist/my-windows-link-linux-amd64") .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if ($Target -eq "windows" -or $Target -eq "all") {
    Write-Host "Building Windows amd64 CLI binary -> dist/my-windows-link.exe"
    $env:CGO_ENABLED = "0"
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    go build -trimpath -ldflags="-s -w" -o (Join-Path $PSScriptRoot "dist/my-windows-link.exe") .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "Building Windows amd64 silent (no-console) agent binary -> dist/my-windows-link-agent.exe"
    go build -trimpath -ldflags="-s -w -H=windowsgui" -o (Join-Path $PSScriptRoot "dist/my-windows-link-agent.exe") .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
Write-Host "Build completed."
