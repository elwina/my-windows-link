<#
.SYNOPSIS
    Stops and removes the My Windows Link Agent scheduled task.
#>
[CmdletBinding()]
param(
    [string]$TaskName = "MyWindowsLink-Agent"
)

$ErrorActionPreference = "Stop"

foreach ($name in @($TaskName, "GeminiRemoteDesktop-Agent", "RemoteDesktopMCP-Agent", "RemoteDesktopMCP-WindowsMCP")) {
    $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if ($task) {
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
        Write-Host "Scheduled task '$name' removed."
    }
}
