<#
.SYNOPSIS
    Registers an interactive user-logon Scheduled Task for the silent (no-console)
    My Windows Link Agent (`dist\my-windows-link-agent.exe`).
    Zero console window popup at logon or during background PowerShell/CUA execution.
#>
[CmdletBinding()]
param(
    [string]$TaskName = "MyWindowsLink-Agent"
)

$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$agentExe = Join-Path $repoRoot "dist\my-windows-link-agent.exe"
$envFile = Join-Path $PSScriptRoot ".env.windows"

if (-not (Test-Path $agentExe)) {
    throw "Missing $agentExe. Run '.\build.ps1 -Target windows' first."
}
if (-not (Test-Path $envFile)) {
    throw "Missing $envFile. Copy windows\.env.windows.example to windows\.env.windows first."
}

foreach ($name in @($TaskName, "GeminiRemoteDesktop-Agent", "RemoteDesktopMCP-Agent", "RemoteDesktopMCP-WindowsMCP")) {
    $existing = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if ($existing) {
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        if ($name -ne $TaskName) {
            Unregister-ScheduledTask -TaskName $name -Confirm:$false
        }
    }
}

# Launch the Windows GUI-subsystem binary directly (no pwsh.exe wrapper -> zero black window flash)
$action = New-ScheduledTaskAction `
    -Execute $agentExe `
    -Argument "agent" `
    -WorkingDirectory $repoRoot

$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME

# Interactive logon keeps the agent inside the active user desktop session
$principal = New-ScheduledTaskPrincipal `
    -UserId $env:USERNAME `
    -LogonType Interactive `
    -RunLevel Limited

$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger $trigger `
    -Principal $principal `
    -Settings $settings `
    -Description "Starts silent My Windows Link Agent (CUA Driver bridge + Async PowerShell) at user logon without console window." `
    -Force | Out-Null

Write-Host "Silent scheduled task '$TaskName' registered (Interactive logon, zero console window)."
Write-Host "Binary: $agentExe"
Write-Host "To start immediately: Start-ScheduledTask -TaskName '$TaskName'"
