# check.ps1 - аудит локальных мисконфигов, дающих путь "обычный юзер -> админ".
# Ничего не меняет: только читает реестр, службы, права, задачи.
# Запуск:
#   powershell -ExecutionPolicy Bypass -File check.ps1

$ErrorActionPreference = 'SilentlyContinue'
$findings = New-Object System.Collections.ArrayList

function Add-Finding([string]$severity, [string]$title, [string]$detail) {
    $null = $findings.Add([pscustomobject]@{ Severity=$severity; Title=$title; Detail=$detail })
}

function Test-WritableDir([string]$dir) {
    if (-not $dir) { return $false }
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { return $false }
    $probe = Join-Path $dir ('.uacprobe_' + [guid]::NewGuid().ToString('N').Substring(0,8))
    try {
        [System.IO.File]::WriteAllText($probe, 'x')
        Remove-Item -LiteralPath $probe -Force
        return $true
    } catch { return $false }
}

function Test-WritableFile([string]$file) {
    if (-not $file) { return $false }
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { return $false }
    try {
        $fs = [System.IO.File]::Open($file, 'Append', 'Write', 'None')
        $fs.Close()
        return $true
    } catch { return $false }
}

function Get-ExePath([string]$cmd) {
    if (-not $cmd) { return $null }
    $c = $cmd.Trim()
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -gt 1) { return $c.Substring(1, $end - 1) }
        return $null
    }
    $m = [regex]::Match($c, '^(.+?\.exe)\b', 'IgnoreCase')
    if ($m.Success) { return $m.Groups[1].Value }
    return $null
}

# --- контекст ---
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($id)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Host ''
Write-Host '=== Аудит мисконфигов: путь user -> admin ===' -ForegroundColor Cyan
Write-Host ("учётка: {0}" -f $id.Name)
Write-Host ("админ:   {0}" -f $(if ($isAdmin) { 'да' } else { 'нет (фильтрованный или обычный юзер)' }))
Write-Host ''

# --- 1. AlwaysInstallElevated ---
foreach ($hive in @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer',
                    'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer')) {
    $v = (Get-ItemProperty -Path $hive -Name AlwaysInstallElevated).AlwaysInstallElevated
    if ($v -eq 1) {
        Add-Finding 'ВЫСОКИЙ' 'AlwaysInstallElevated=1' "$hive — любой MSI выполнится от SYSTEM"
    }
}

# --- 2. Автологин с открытым паролем ---
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$dp = (Get-ItemProperty -Path $wl -Name DefaultPassword).DefaultPassword
$au = (Get-ItemProperty -Path $wl -Name AutoAdminLogon).AutoAdminLogon
if ($dp) {
    $u = (Get-ItemProperty -Path $wl -Name DefaultUserName).DefaultUserName
    Add-Finding 'КРИТИЧНЫЙ' 'Автологин с паролем в открытом виде' "$wl DefaultPassword (пользователь: $u)"
}
elseif ($au -eq '1') {
    Add-Finding 'СРЕДНИЙ' 'Включён автологин' 'AutoAdminLogon=1, пароль не найден'
}

# --- 3. Службы ---
$svcRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services'
$svcDirs = @{}
foreach ($k in (Get-ChildItem -Path $svcRoot)) {
    $imgRaw = (Get-ItemProperty -Path $k.PSPath -Name ImagePath).ImagePath
    if (-not $imgRaw) { continue }
    $imgRaw = [Environment]::ExpandEnvironmentVariables($imgRaw)
    $exe = Get-ExePath $imgRaw
    if (-not $exe) { continue }
    $name = $k.PSChildName

    # путь без кавычек, а в нём пробелы -> классический unquoted service path
    if (-not $imgRaw.TrimStart().StartsWith('"') -and $exe -match ' ' -and $exe -notmatch '^[A-Za-z]:\\[^ ]+\.exe$') {
        Add-Finding 'СРЕДНИЙ' 'Unquoted service path' "$name : $exe"
    }

    # записываемый каталог или сам бинарник службы
    $dir = Split-Path -Path $exe -Parent
    if ($dir -and -not $svcDirs.ContainsKey($dir.ToLower())) {
        $svcDirs[$dir.ToLower()] = $true
        if (Test-WritableDir $dir) {
            Add-Finding 'ВЫСОКИЙ' 'Записываемый каталог службы' "$dir (служба: $name)"
        }
    }
    if (Test-WritableFile $exe) {
        Add-Finding 'ВЫСОКИЙ' 'Записываемый бинарник службы' "$exe (служба: $name)"
    }
}

# --- 4. Записываемые каталоги в PATH ---
$pathDirs = ($env:Path -split ';') | Where-Object { $_ -and $_.Trim() } | Select-Object -Unique
foreach ($d in $pathDirs) {
    $d = $d.TrimEnd('\')
    if (Test-WritableDir $d) {
        Add-Finding 'СРЕДНИЙ' 'Записываемый каталог в PATH' $d
    }
}

# --- 5. Задачи планировщика ---
$tasks = schtasks /query /fo csv /v 2>$null | ConvertFrom-Csv
foreach ($t in $tasks) {
    $target = $t.'Задача, которую нужно выполнить'
    if (-not $target) { $target = $t.'Task To Run' }
    if (-not $target -or $target -eq 'N/A') { continue }
    $exe = Get-ExePath $target
    if (-not $exe) { continue }
    if (Test-WritableFile $exe) {
        Add-Finding 'ВЫСОКИЙ' 'Записываемый бинарник задачи' ("{0} : {1}" -f $t.TaskName, $exe)
    }
}

# --- 6. Сохранённые креды ---
$ck = cmdkey /list 2>$null | Out-String
if ($ck -match 'Пользователь:|User:') {
    Add-Finding 'СРЕДНИЙ' 'Сохранённые учётки в Credential Manager' 'проверь: cmdkey /list'
}

# --- 7. Текущий пользователь в администраторах? ---
$groups = whoami /groups 2>$null | Out-String
if ($groups -match 'S-1-5-32-544') {
    if ($groups -match 'S-1-16-12288') {
        Write-Host 'контекст: токен уже HIGH (админ)' -ForegroundColor Green
    } else {
        Write-Host 'контекст: split-token админ (SID админа есть, deny-only) — обход UAC возможен' -ForegroundColor Yellow
    }
} else {
    Write-Host 'контекст: обычный пользователь — SID администратора отсутствует' -ForegroundColor Red
}

# --- вывод ---
Write-Host ''
if ($findings.Count -eq 0) {
    Write-Host 'Находок нет: ни одного из известных мисконфигов не обнаружено.' -ForegroundColor Green
    Write-Host 'Значит путь user -> admin на этой машине есть только через уязвимость или креды.' -ForegroundColor Green
} else {
    Write-Host ("Найдено: {0}" -f $findings.Count) -ForegroundColor Yellow
    Write-Host ''
    foreach ($f in ($findings | Sort-Object Severity)) {
        $color = switch ($f.Severity) { 'КРИТИЧНЫЙ' { 'Red' } 'ВЫСОКИЙ' { 'Yellow' } default { 'Gray' } }
        Write-Host ("[{0}] {1}" -f $f.Severity, $f.Title) -ForegroundColor $color
        Write-Host ("        {0}" -f $f.Detail)
    }
}
Write-Host ''