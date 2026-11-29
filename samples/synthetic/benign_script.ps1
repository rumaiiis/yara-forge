# Benign PowerShell script for listing system services
# This is a synthetic sample for testing purposes

$services = Get-Service | Where-Object { $_.Status -eq 'Running' }
$services | Format-Table -Property Name, DisplayName, Status -AutoSize

$uptime = (Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
Write-Host "System uptime: $($uptime.Days) days, $($uptime.Hours) hours"

$diskInfo = Get-PSDrive -PSProvider FileSystem | Select-Object Name, Used, Free
$diskInfo | Format-Table -AutoSize

Write-Host "Service audit complete."
