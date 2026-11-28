<#
.SYNOPSIS
    ProxyCleanup 常驻监视器：代理程序一退出，立刻清理系统里的代理痕迹。

.DESCRIPTION
    轮询指定的代理进程（默认 FlClash / FlClashCore / Clash Verge / mihomo / sing-box 等交互进程）。
    一旦检测到“之前还在运行、现在没了”，就调用 ProxyCleanup.ps1 做一次清理。

    用它搭配计划任务（Install-Watcher.ps1）可实现“每次代理关闭后自动清理”，
    也可以直接手动运行一段时间。

.PARAMETER ProcessNames
    要监视的进程名，可传多个，默认覆盖常见代理客户端。

.PARAMETER CleanArgs
    传给 ProxyCleanup.ps1 的参数，默认 '-Clean -Deep'。
    想先观察可以传 '-Scan'。

.PARAMETER IntervalSeconds
    轮询间隔，默认 1 秒（最小 1 秒）。

.PARAMETER ExitDelaySeconds
    检测到退出后等多久再清理，默认 2 秒（留时间让代理自己收尾）。

.PARAMETER VerifySeconds
    清理完再等几秒复查一次系统代理；若又被打开（代理收尾时把自己写回注册表），补一次清理。默认 5 秒，0 表示不复查。

.PARAMETER Loop
    常驻（计划任务用）。不加则处理完一次就退出。

.PARAMETER IdleCleanOnStart
    启动时如果代理本来就没在运行且系统有代理残留，先清一次，默认开启。

.EXAMPLE
    .\ProxyWatcher.ps1
    手动盯一次：代理退出后清理，然后退出。

.EXAMPLE
    .\ProxyWatcher.ps1 -Loop -CleanArgs '-Clean -Deep'
    常驻监视（计划任务就是跑这个）。
#>
[CmdletBinding()]
param(
    [string[]]$ProcessNames = @(
        'FlClash','FlClashCore','clash-verge','verge-mihomo','verge-mihomo-alpha',
        'clash','Clash for Windows','clash-nyanpasu','nyanpasu-mihomo','clash-rs',
        'ClashMi','clashmi','mihomo','Mihomo Party','mihomo-party','sing-box','singbox',
        'v2rayN','v2ray','xray','Netch','nekoray','nekobox','nekobox_core',
        'Hiddify','HiddifyCli','hysteria','tuic','Shadowsocks','sslocal'
    ),
    [string]$CleanArgs = '-Clean -Deep',
    [int]$IntervalSeconds = 1,
    [int]$ExitDelaySeconds = 2,
    [int]$VerifySeconds = 5,
    [switch]$Loop,
    $IdleCleanOnStart = $true,
    [switch]$Quiet
)

$ErrorActionPreference = 'Continue'
if ($IdleCleanOnStart -is [string]) {
    $IdleCleanOnStart = -not ($IdleCleanOnStart.Trim() -match '^(0|false|\$false|no|off)$')
} else {
    $IdleCleanOnStart = [bool]$IdleCleanOnStart
}
if ($IntervalSeconds -lt 1) { $IntervalSeconds = 1 }
if ($ExitDelaySeconds -lt 0) { $ExitDelaySeconds = 0 }
if ($VerifySeconds -lt 0) { $VerifySeconds = 0 }

$PS       = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$here     = Split-Path -Parent $MyInvocation.MyCommand.Path
$cleaner  = Join-Path $here 'ProxyCleanup.ps1'
$localApp = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { [Environment]::GetFolderPath('LocalApplicationData') }
$logDir   = Join-Path $localApp 'ProxyCleanup'
$log      = Join-Path $logDir 'watcher.log'
$envPat   = '^(HTTP|HTTPS|ALL|NO|FTP|SOCKS)_PROXY$'

function Log([string]$m) {
    $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m
    try {
        if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
        if ((Test-Path $log) -and ((Get-Item $log).Length -gt 1MB)) {
            Move-Item -Path $log -Destination "$log.old" -Force
        }
        Add-Content -Path $log -Value $line -Encoding UTF8
    } catch { }
    if (-not $Quiet) { Write-Host $line -ForegroundColor DarkGray }
}

function Get-ProxyProcs {
    @(Get-Process -ErrorAction SilentlyContinue |
       Where-Object { $ProcessNames -contains $_.ProcessName -and $_.SessionId -ne 0 })
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal $id
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-WinInetDirty([string]$regKey) {
    if (-not (Test-Path $regKey)) { return $false }
    $props = Get-ItemProperty -Path $regKey -ErrorAction SilentlyContinue
    if ($props) {
        if ($props.ProxyEnable -eq 1 -or $props.ProxyServer -or $props.AutoConfigURL -or $props.ProxyOverride) {
            return $true
        }
    }
    $connKey = Join-Path $regKey 'Connections'
    foreach ($blobName in @('DefaultConnectionSettings', 'SavedLegacySettings')) {
        try {
            $b = (Get-ItemProperty -Path $connKey -Name $blobName -ErrorAction Stop).$blobName
            if ($b -and $b.Length -ge 12) {
                $flg = [BitConverter]::ToUInt32($b, 8)
                if (($flg -band 0x06) -ne 0) { return $true }
            }
        } catch { }
    }
    return $false
}

function Test-NeedsClean {
    if (Test-WinInetDirty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings') { return $true }

    foreach ($entry in [Environment]::GetEnvironmentVariables('User').GetEnumerator()) {
        if (([string]$entry.Key -match $envPat) -and $entry.Value) { return $true }
    }

    if (Test-Admin) {
        if (Test-WinInetDirty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Internet Settings') { return $true }
        if (Test-WinInetDirty 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings') { return $true }

        foreach ($entry in [Environment]::GetEnvironmentVariables('Machine').GetEnumerator()) {
            if (([string]$entry.Key -match $envPat) -and $entry.Value) { return $true }
        }

        foreach ($whKey in @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\Connections'
        )) {
            try {
                $wb = (Get-ItemProperty -Path $whKey -Name WinHttpSettings -ErrorAction Stop).WinHttpSettings
                if ($wb -and $wb.Length -ge 12) {
                    $flg = [BitConverter]::ToUInt32($wb, 8)
                    if (($flg -band 0x06) -ne 0) { return $true }
                }
            } catch { }
        }
    }
    return $false
}

function Invoke-Clean {
    $argList = @($CleanArgs -split '\s+' | Where-Object { $_ })
    if ((-not (Test-Admin)) -and ($argList -contains '-Deep') -and ($argList -notcontains '-NoElevate')) {
        $argList += '-NoElevate'
    }
    Log ("CLEAN 触发：{0}" -f ($argList -join ' '))
    try {
        $out = & $PS -NoProfile -ExecutionPolicy Bypass -File $cleaner @argList 2>&1
        $code = $LASTEXITCODE
        Log ("CLEAN 结束 exit={0}" -f $code)
        $tail = ($out | Select-Object -Last 3) -join ' | '
        if ($tail) { Log ("CLEAN 输出：{0}" -f $tail) }
    } catch {
        Log ('CLEAN 失败：' + $_.Exception.Message)
    }
}

if (-not (Test-Path $cleaner)) { Log "找不到 $cleaner"; exit 2 }

# 单实例：计划任务和启动项可能同时拉起，只让第一个干活
$mutex = New-Object System.Threading.Mutex($false, 'Local\ProxyCleanupWatcher')
$acquired = $false
try {
    $acquired = $mutex.WaitOne(0)
} catch [System.Threading.AbandonedMutexException] {
    $acquired = $true
    Log '接管上次异常退出的监视器互斥锁'
}
if (-not $acquired) {
    Log '已有监视器在运行，本实例退出'
    $mutex.Dispose()
    exit 0
}

try {
    Log ("WATCH 启动 监视={0} 参数='{1}' 循环={2} 管理员={3}" -f ($ProcessNames -join ','), $CleanArgs, $Loop, (Test-Admin))

    $running = Get-ProxyProcs
    $wasRunning = ($running.Count -gt 0)
    if (-not $wasRunning -and $IdleCleanOnStart) {
        if (Test-NeedsClean) {
            Log '启动时没有代理在运行且存在残留，先清理一次'
            Invoke-Clean
        } else {
            Log '启动时系统已干净，跳过初始清理'
        }
    }

    while ($true) {
        Start-Sleep -Seconds $IntervalSeconds
        $running = Get-ProxyProcs
        $now = ($running.Count -gt 0)

        if ($wasRunning -and -not $now) {
            Log '检测到代理进程已退出（点关闭按钮 / 托盘退出都算）'
            if ($ExitDelaySeconds -gt 0) { Start-Sleep -Seconds $ExitDelaySeconds }

            $recheck = Get-ProxyProcs
            if ($recheck.Count -gt 0) {
                Log ("等待期间代理已重新启动（{0}），取消本次清理" -f (($recheck | ForEach-Object { $_.ProcessName }) -join ','))
                $now = $true
            } else {
                Invoke-Clean
                # 复查：有些代理在退出的最后一刻会把系统代理写回去，补一刀。
                # 但如果你已经重新打开了代理，那「系统代理被打开」是正常的，不能清——否则会把刚开的代理又关掉。
                if ($VerifySeconds -gt 0) {
                    Start-Sleep -Seconds $VerifySeconds
                    $again = Get-ProxyProcs
                    if ($again.Count -gt 0) {
                        Log ("复查：代理已重新启动（{0}），跳过" -f (($again | ForEach-Object { $_.ProcessName }) -join ','))
                        $now = $true
                    } else {
                        if (Test-NeedsClean) {
                            Log '复查：仍有代理配置残留或被写回，补一次清理'
                            Invoke-Clean
                        } else {
                            Log '复查：系统代理保持关闭'
                        }
                    }
                }
                if (-not $Loop) { Log 'WATCH 结束（单次模式）'; break }
            }
        }
        elseif (-not $wasRunning -and $now) {
            Log ("检测到代理启动：{0}" -f (($running | ForEach-Object { $_.ProcessName }) -join ','))
        }

        $wasRunning = $now
    }
} finally {
    if ($acquired) { try { $mutex.ReleaseMutex() } catch { } }
    $mutex.Dispose()
}
