<#
.SYNOPSIS
    安装/卸载「代理关闭后自动清理」的常驻监视器。

.DESCRIPTION
    两种安装方式：
      1) 计划任务（需要管理员）：用户登录时以最高权限启动 ProxyWatcher.ps1 -Loop。
      2) 启动项快捷方式（不需要管理员）：放进「启动」文件夹，登录时静默运行同一个脚本。
    计划任务能顺带清理 WinHTTP / TUN 网卡 / 防火墙规则；启动项方式只清理当前用户的
    WinINET 设置（对 ACE 检测来说已足够），但完全不需要 UAC。

.PARAMETER Startup
    用「启动项快捷方式」方式安装（不需要管理员）。

.PARAMETER Uninstall
    两种方式都卸载，并结束正在运行的监视器。

.PARAMETER Status
    只查看当前安装状态。

.PARAMETER StartNow
    安装后立刻启动一次（不必重新登录）。
#>
[CmdletBinding()]
param(
    [switch]$Startup,
    [switch]$Uninstall,
    [switch]$Status,
    [switch]$StartNow,
    [string]$RelayFile
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$watcher = Join-Path $here 'ProxyWatcher.ps1'
$taskName = 'ProxyCleanup-Watcher'
$startupDir = [Environment]::GetFolderPath('Startup')
if (-not $startupDir -and $env:APPDATA) {
    $startupDir = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'
}
$shortcutPath = if ($startupDir) { Join-Path $startupDir 'ProxyCleanup.lnk' } else { $null }
$PS = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"

function Say([string]$msg, [string]$color = 'Gray') {
    if ($RelayFile) {
        try { Add-Content -Path $RelayFile -Value ("{0}`t{1}" -f $color, $msg) -Encoding UTF8 } catch { }
    } else {
        Write-Host $msg -ForegroundColor $color
    }
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal $id
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Elevate([string[]]$extraArgs) {
    $relay = Join-Path ([IO.Path]::GetTempPath()) ("proxycleanup-inst-{0}.tmp" -f [guid]::NewGuid().ToString('N'))
    $quotedFile  = '"' + $PSCommandPath + '"'
    $quotedRelay = '"' + $relay + '"'
    $argParts = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $quotedFile) + $extraArgs + @('-RelayFile', $quotedRelay)
    $argLine = $argParts -join ' '

    $p = Start-Process -FilePath $PS -ArgumentList $argLine -Verb RunAs -Wait -PassThru
    if (Test-Path $relay) {
        try {
            foreach ($line in (Get-Content -Path $relay -Encoding UTF8)) {
                $idx = $line.IndexOf("`t")
                if ($idx -gt 0) {
                    $col = $line.Substring(0, $idx)
                    $txt = $line.Substring($idx + 1)
                    try { Write-Host $txt -ForegroundColor $col } catch { Write-Host $txt }
                } else {
                    Write-Host $line
                }
            }
        } finally {
            Remove-Item -Path $relay -Force -ErrorAction SilentlyContinue
        }
    }
    return $p.ExitCode
}

function Install-Startup {
    if (-not $shortcutPath) { throw '无法定位当前用户的「启动」文件夹，无法创建快捷方式。' }
    if (-not (Test-Path $startupDir)) { New-Item -ItemType Directory -Path $startupDir -Force | Out-Null }
    $shell = New-Object -ComObject WScript.Shell
    $lnk = $shell.CreateShortcut($shortcutPath)
    $lnk.TargetPath = $PS
    $lnk.Arguments = ('-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}" -Loop -Quiet' -f $watcher)
    $lnk.WorkingDirectory = $here
    $lnk.WindowStyle = 7
    $lnk.Description = '代理关闭后自动清理系统代理痕迹（ProxyCleanup）'
    $lnk.Save()
    Say "已安装启动项：$shortcutPath" 'Green'
    Say '  登录时静默启动 ProxyWatcher.ps1 -Loop -Quiet（不需要管理员）。' 'DarkGray'
    Say '  它只清理当前用户的 IE/WinINET 代理设置，对 ACE 检测已足够。' 'DarkGray'
}

function Remove-Startup {
    if ($shortcutPath) {
        try {
            if (Test-Path $shortcutPath -ErrorAction Stop) {
                Remove-Item $shortcutPath -Force
                Say "已删除启动项：$shortcutPath" 'Green'
                return $true
            }
        } catch { }
    }
    return $false
}

function Get-RunningWatchers {
    try {
        return @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction SilentlyContinue |
                 Where-Object { $_.CommandLine -like '*ProxyWatcher.ps1*' })
    } catch {
        return @()
    }
}

function Stop-Watchers {
    $procs = Get-RunningWatchers
    $stopped = 0
    foreach ($p in $procs) {
        try {
            Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop
            $stopped++
        } catch { }
    }
    return $stopped
}

# ---------------- 状态 ----------------
if ($Status) {
    $t = $null
    $taskErr = $false
    try { $t = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue } catch { $taskErr = $true }
    if ($t) {
        try {
            $i = Get-ScheduledTaskInfo -TaskName $taskName
            Say "计划任务：$taskName  状态=$($t.State)  上次=$($i.LastRunTime)  结果=0x$('{0:X}' -f $i.LastTaskResult)" 'Cyan'
        } catch {
            Say "计划任务：$taskName  状态=$($t.State)" 'Cyan'
        }
    } elseif ($taskErr) {
        Say "计划任务：无法查询（无计划任务查询权限或 CIM 不可用）" 'DarkYellow'
    } else {
        Say "计划任务：未安装" 'Yellow'
    }
    $lnkExists = $false
    $lnkErr = $false
    if ($shortcutPath) {
        try { $lnkExists = [bool](Test-Path $shortcutPath -ErrorAction Stop) } catch { $lnkErr = $true }
    }
    if ($lnkExists) {
        Say "启动项：已安装  $shortcutPath" 'Cyan'
    } elseif ($lnkErr) {
        Say "启动项：无法查询（无访问权限）" 'DarkYellow'
    } else {
        Say "启动项：未安装" 'Yellow'
    }
    $running = Get-RunningWatchers
    if ($running.Count -gt 0) {
        $pids = ($running | ForEach-Object { $_.ProcessId }) -join ','
        Say ("监视器进程：{0} 个（PID: {1}）" -f $running.Count, $pids) 'Cyan'
    } else {
        Say "监视器进程：0 个" 'Yellow'
    }
    exit 0
}

# ---------------- 卸载 ----------------
if ($Uninstall) {
    $did = $false
    $failedAdmin = $false
    $t = $null
    try { $t = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue } catch { $t = $null }
    if ($t) {
        if (-not (Test-Admin)) {
            Say '删除计划任务需要管理员，正在请求 UAC…' 'Yellow'
            try {
                $code = Elevate @('-Uninstall')
                exit $code
            } catch {
                Say 'UAC 被取消或失败，无法删除计划任务（将继续清理启动项与进程）。' 'Red'
                $failedAdmin = $true
            }
        } else {
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
            Say "已删除计划任务 $taskName" 'Green'
            $did = $true
        }
    }
    if (Remove-Startup) { $did = $true }
    $stoppedCount = Stop-Watchers
    if ($stoppedCount -gt 0) {
        Say ("已停止监视器进程：{0} 个" -f $stoppedCount) 'Green'
        $did = $true
    }
    if (-not $did -and -not $failedAdmin) { Say '没有安装过，无需删除。' 'Yellow' }
    if ($failedAdmin) { exit 1 }
    exit 0
}

# ---------------- 安装 ----------------
if (-not (Test-Path $watcher)) { throw "找不到 $watcher" }

if ($Startup -or -not (Test-Admin)) {
    if (-not $Startup) {
        # 非管理员时优先尝试计划任务（能多清 WinHTTP/TUN），被拒绝就回退到启动项
        Say '尝试注册计划任务（会弹一次 UAC）…' 'Yellow'
        try {
            $forward = @()
            if ($StartNow) { $forward += '-StartNow' }
            $code = Elevate $forward
            exit $code
        } catch {
            Say 'UAC 被取消或失败，改用不需要管理员的「启动项」方式。' 'Yellow'
        }
    }
    $existingTask = $null
    try { $existingTask = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue } catch { $existingTask = $null }
    if ($existingTask) {
        Say "提示：系统里同时存在计划任务 $taskName（单实例互斥锁会防止双开）。" 'DarkYellow'
    }
    Install-Startup
    if ($StartNow) {
        $null = Stop-Watchers
        Start-Sleep -Milliseconds 300
        Start-Process -FilePath $PS -WindowStyle Hidden -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File "{0}" -Loop -Quiet' -f $watcher)
        Say '已立即启动监视器。' 'Green'
    } else {
        Say '下次登录会自动生效；想立刻生效可重跑并加 -StartNow。' 'Yellow'
    }
    exit 0
}

# 管理员路径：注册计划任务
$currentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute $PS `
    -Argument ('-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}" -Loop -Quiet' -f $watcher)
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit ([TimeSpan]::Zero)
$principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Highest

Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings `
    -Principal $principal -Description '代理程序退出后自动清理系统代理痕迹（ProxyCleanup）' -Force | Out-Null

# 移除旧的非提权启动项，避免登录时双入口抢互斥锁
$null = Remove-Startup

Say "已安装计划任务：$taskName（最高权限）" 'Green'
Say '  触发：用户登录时；动作：ProxyWatcher.ps1 -Loop -Quiet' 'DarkGray'
Say '  可顺带清理 WinHTTP、TUN 网卡与防火墙规则。' 'DarkGray'

if ($StartNow) {
    Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    $null = Stop-Watchers
    Start-Sleep -Milliseconds 300
    Start-ScheduledTask -TaskName $taskName
    Say '已立即启动。' 'Green'
} else {
    Say '下次登录自动生效；想立刻生效可重跑并加 -StartNow。' 'Yellow'
}
