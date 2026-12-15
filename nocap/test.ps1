$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$dist = Join-Path $root 'dist'
$probe = Join-Path $root 'probe'
$hostExe = Join-Path $probe 'win_host.exe'
$cap = Join-Path $probe 'capture_probe.exe'
$nocap = Join-Path $dist 'nocap.exe'

function Wait-Window($procId) {
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 150
        $null = & $cap $procId 'probe-wait' 2>&1
        if ($LASTEXITCODE -eq 0) { return $true }
    }
    return $false
}

Write-Host "=== nocap end-to-end capture test ===" -ForegroundColor Cyan

$p = Start-Process -FilePath $hostExe -PassThru -RedirectStandardOutput (Join-Path $probe 'host.log')
if (-not (Wait-Window $p.Id)) {
    Write-Host "[!] probe window never appeared" -ForegroundColor Red
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    exit 1
}
Write-Host "probe pid = $($p.Id)"

& $cap $p.Id 'baseline        '
& $nocap hide $p.Id | Out-Null
Start-Sleep -Milliseconds 500
& $cap $p.Id 'after hide      '
& $nocap status $p.Id
& $nocap show $p.Id | Out-Null
Start-Sleep -Milliseconds 500
& $cap $p.Id 'after show      '
& $nocap status $p.Id

Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue

Write-Host "`n=== launch-with-flag test ===" -ForegroundColor Cyan
$launched = $null
$nocapOut = Join-Path $probe 'launch.log'
$proc = Start-Process -FilePath $nocap -ArgumentList '--', $hostExe -PassThru -RedirectStandardOutput $nocapOut
Start-Sleep -Seconds 2
$log = Get-Content $nocapOut -Raw
Write-Host $log.Trim()
$childPid = [int]([regex]::Match($log, 'pid (\d+)').Groups[1].Value)
if ($childPid) {
    Start-Sleep -Milliseconds 400
    & $cap $childPid 'launched hidden '
    & $nocap status $childPid
    Stop-Process -Id $childPid -Force -ErrorAction SilentlyContinue
}
Get-Process win_host -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

