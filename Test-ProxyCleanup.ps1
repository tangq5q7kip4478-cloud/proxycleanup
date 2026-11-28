<#
.SYNOPSIS
    ProxyCleanup 只读自检脚本（编码、语法、核心解析/匹配单元测试、CLI 冒烟）。
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$PS   = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$script:Passed = 0

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw "ASSERTION FAILED: $Message"
    }
    $script:Passed++
    Write-Host ("  [PASS] {0}" -f $Message) -ForegroundColor Green
}

function Assert-Equal($Actual, $Expected, [string]$Message) {
    if ($Actual -ne $Expected) {
        throw "ASSERTION FAILED: $Message (expected='$Expected', actual='$Actual')"
    }
    $script:Passed++
    Write-Host ("  [PASS] {0}" -f $Message) -ForegroundColor Green
}

function New-SyntheticConnBlob([uint32]$Version, [uint32]$Counter, [uint32]$Flags, [string]$Server, [string]$Override, [string]$Pac) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write($Version)
    $bw.Write($Counter)
    $bw.Write($Flags)
    foreach ($s in @($Server, $Override, $Pac)) {
        if ($s) {
            [byte[]]$bytes = [Text.Encoding]::ASCII.GetBytes($s)
            $bw.Write([int32]$bytes.Length)
            $bw.Write($bytes)
        } else {
            $bw.Write([int32]0)
        }
    }
    $bw.Write([byte[]](New-Object byte[] 16))
    $bw.Flush()
    return ,$ms.ToArray()
}

function New-SyntheticWinHttpBlob([uint32]$Flags, [string]$Proxy, [string]$Bypass) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([uint32]0x18)
    $bw.Write([uint32]0)
    $bw.Write($Flags)
    foreach ($s in @($Proxy, $Bypass)) {
        if ($s) {
            [byte[]]$bytes = [Text.Encoding]::ASCII.GetBytes($s)
            $bw.Write([int32]$bytes.Length)
            $bw.Write($bytes)
        } else {
            $bw.Write([int32]0)
        }
    }
    $bw.Flush()
    return ,$ms.ToArray()
}

Write-Host '=== 1. 编码与语法检查 ===' -ForegroundColor Cyan
$ps1Files = @(Get-ChildItem -Path $here -Filter '*.ps1' -File)
Assert-True ($ps1Files.Count -ge 4) '存在全部 .ps1 脚本'
foreach ($f in $ps1Files) {
    $b = [IO.File]::ReadAllBytes($f.FullName)
    $hasBom = ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF)
    Assert-True $hasBom "$($f.Name) 包含 UTF-8 BOM"

    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tok, [ref]$err)
    Assert-Equal $err.Count 0 "$($f.Name) PowerShell 语法无错误"
}

$cmdBytes = [IO.File]::ReadAllBytes((Join-Path $here 'ProxyCleanup.cmd'))
$cmdHasBom = ($cmdBytes.Length -ge 3 -and $cmdBytes[0] -eq 0xEF -and $cmdBytes[1] -eq 0xBB -and $cmdBytes[2] -eq 0xBF)
Assert-True (-not $cmdHasBom) 'ProxyCleanup.cmd 不含 UTF-8 BOM'
$cmdCrlf = 0; $cmdBareLf = 0
for ($i = 0; $i -lt $cmdBytes.Length; $i++) {
    if ($cmdBytes[$i] -eq 0x0A) {
        if ($i -gt 0 -and $cmdBytes[$i - 1] -eq 0x0D) { $cmdCrlf++ } else { $cmdBareLf++ }
    }
}
Assert-Equal $cmdBareLf 0 'ProxyCleanup.cmd 不含裸 LF 换行'
Assert-True ($cmdCrlf -gt 0) 'ProxyCleanup.cmd 使用 CRLF 换行'

Write-Host '=== 2. 核心函数单元测试 ===' -ForegroundColor Cyan
. (Join-Path $here 'ProxyCleanup.ps1')

# 2.1 WinINET blob 解析与清理生成
$dirtyBlob = New-SyntheticConnBlob 0x46 0x70 0x0B '127.0.0.1:7890' '<local>' 'http://127.0.0.1:7891/pac'
$parsed = Get-ConnBlobInfo $dirtyBlob
Assert-True ($null -ne $parsed) 'Get-ConnBlobInfo 解析合成 blob 成功'
Assert-Equal $parsed.Version ([uint32]0x46) 'Get-ConnBlobInfo Version 正确'
Assert-Equal $parsed.Counter ([uint32]0x70) 'Get-ConnBlobInfo Counter 正确'
Assert-Equal $parsed.Flags ([uint32]0x0B) 'Get-ConnBlobInfo Flags 正确'
Assert-True $parsed.ProxyOn 'Get-ConnBlobInfo ProxyOn 为 true'
Assert-True $parsed.AutoDetectOn 'Get-ConnBlobInfo AutoDetectOn 为 true'
Assert-Equal $parsed.Server '127.0.0.1:7890' 'Get-ConnBlobInfo Server 正确'
Assert-Equal $parsed.Override '<local>' 'Get-ConnBlobInfo Override 正确'
Assert-Equal $parsed.Pac 'http://127.0.0.1:7891/pac' 'Get-ConnBlobInfo Pac 正确'
Assert-True $parsed.Dirty 'Get-ConnBlobInfo Dirty 为 true'

$cleanKeepAd = New-DirectConnBlob $dirtyBlob $false
$parsedKeepAd = Get-ConnBlobInfo $cleanKeepAd
Assert-Equal $parsedKeepAd.Counter ([uint32]0x71) 'New-DirectConnBlob 递增 Counter'
Assert-True (-not $parsedKeepAd.Dirty) 'New-DirectConnBlob 清除代理标记与字符串'
Assert-True $parsedKeepAd.AutoDetectOn 'New-DirectConnBlob(clearAutoDetect=$false) 保留 AutoDetect 位'

$cleanClearAd = New-DirectConnBlob $dirtyBlob $true
$parsedClearAd = Get-ConnBlobInfo $cleanClearAd
Assert-True (-not $parsedClearAd.Dirty) 'New-DirectConnBlob(clearAutoDetect=$true) Dirty 为 false'
Assert-True (-not $parsedClearAd.AutoDetectOn) 'New-DirectConnBlob(clearAutoDetect=$true) 清除 AutoDetect 位'

# 2.2 WinHTTP blob 解析
$whNull = Get-WinHttpBlobInfo $null
Assert-True $whNull.Direct 'Get-WinHttpBlobInfo($null) 视为直连'
$whDirectBytes = New-SyntheticWinHttpBlob 0x01 '' ''
$whDirect = Get-WinHttpBlobInfo $whDirectBytes
Assert-True $whDirect.Direct 'Get-WinHttpBlobInfo 20字节直连 blob 解析为 Direct'
$whProxyBytes = New-SyntheticWinHttpBlob 0x03 '127.0.0.1:7890' 'localhost;<local>'
$whProxy = Get-WinHttpBlobInfo $whProxyBytes
Assert-True (-not $whProxy.Direct) 'Get-WinHttpBlobInfo 代理 blob 解析为非直连'
Assert-Equal $whProxy.Proxy '127.0.0.1:7890' 'Get-WinHttpBlobInfo Proxy 提取正确'
Assert-Equal $whProxy.Bypass 'localhost;<local>' 'Get-WinHttpBlobInfo Bypass 提取正确'

# 2.3 TUN 网卡白名单与匹配
Assert-True (Test-TunAdapterMatch 'FlClash' 'Wintun Userspace Tunnel') 'TUN 匹配 FlClash Wintun'
Assert-True (Test-TunAdapterMatch 'utun0' 'Some Tunnel') 'TUN 匹配 utun0'
Assert-True (Test-TunAdapterMatch 'Meta' 'Wintun Userspace Tunnel') 'TUN 匹配 Meta'
Assert-True (Test-TunAdapterMatch 'sing-tun' 'sing-tun Tunnel') 'TUN 匹配 sing-tun'
Assert-True (-not (Test-TunAdapterMatch 'Tailscale' 'Wintun Userspace Tunnel')) 'TUN 排除 Tailscale'
Assert-True (-not (Test-TunAdapterMatch 'UU加速器' 'Wintun Userspace Tunnel')) 'TUN 排除 UU加速器'
Assert-True (-not (Test-TunAdapterMatch 'Sangfor EasyConnect' 'Virtual Adapter')) 'TUN 排除深信服'
Assert-True (-not (Test-TunAdapterMatch 'wg0' 'WireGuard Tunnel')) 'TUN 排除纯 WireGuard'

# 2.4 多协议代理端口提取
$ports = Get-ProxyPortsFromWinInet @(
    [pscustomobject]@{
        Server     = 'http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891'
        BlobServer = ''
        Pac        = 'http://127.0.0.1:7892/proxy.pac'
        BlobPac    = ''
    }
)
Assert-Equal ($ports -join ',') '7890,7891,7892' 'Get-ProxyPortsFromWinInet 提取多端口与本地 PAC 端口'

# 2.5 Test-HasProxyTrace
$cleanState = [pscustomobject]@{
    WinInet       = @([pscustomobject]@{ HasResidual = $false; AutoDetect = 0; BlobAutoDetect = $false })
    WinHttpDirect = $true
    EnvVars       = @()
    TunAdapters   = @()
    FirewallRules = @()
}
Assert-True (-not (Test-HasProxyTrace $cleanState $true)) 'Test-HasProxyTrace 在干净状态返回 false'

$pacOnlyState = [pscustomobject]@{
    WinInet       = @([pscustomobject]@{ HasResidual = $true; AutoDetect = 0; BlobAutoDetect = $false })
    WinHttpDirect = $true; EnvVars = @(); TunAdapters = @(); FirewallRules = @()
}
Assert-True (Test-HasProxyTrace $pacOnlyState $false) 'Test-HasProxyTrace 在 PAC/Blob 残留状态返回 true'

$whDirtyState = [pscustomobject]@{
    WinInet       = @([pscustomobject]@{ HasResidual = $false; AutoDetect = 0; BlobAutoDetect = $false })
    WinHttpDirect = $false; EnvVars = @(); TunAdapters = @(); FirewallRules = @()
}
Assert-True (Test-HasProxyTrace $whDirtyState $false) 'Test-HasProxyTrace 在 WinHTTP 非直连状态返回 true'

$envDirtyState = [pscustomobject]@{
    WinInet       = @([pscustomobject]@{ HasResidual = $false; AutoDetect = 0; BlobAutoDetect = $false })
    WinHttpDirect = $true
    EnvVars       = @([pscustomobject]@{ Name = 'HTTP_PROXY'; Scope = 'User'; Value = 'http://127.0.0.1:7890' })
    TunAdapters   = @(); FirewallRules = @()
}
Assert-True (Test-HasProxyTrace $envDirtyState $false) 'Test-HasProxyTrace 在环境变量残留状态返回 true'

# 2.6 Save-Backup 保留上限测试（在临时目录执行并清理）
$tmpRoot = Join-Path ([IO.Path]::GetTempPath()) ("proxycleanup-test-{0}" -f [guid]::NewGuid().ToString('N'))
$tmpBakDir = Join-Path $tmpRoot 'backups'
$tmpLatest = Join-Path $tmpRoot 'backup-latest.json'
try {
    New-Item -ItemType Directory -Path $tmpBakDir -Force | Out-Null
    for ($i = 1; $i -le 22; $i++) {
        $f = Join-Path $tmpBakDir ("backup-20260101-0000{0:D2}.json" -f $i)
        Set-Content -Path $f -Value '{}' -Encoding UTF8
        (Get-Item $f).LastWriteTime = (Get-Date).AddMinutes(-30 + $i)
    }
    $fakeState = [pscustomobject]@{
        WinHttp       = @([pscustomobject]@{ Arch = '64位'; Direct = $true; Proxy = ''; Bypass = '' })
        EnvVars       = @()
        TunAdapters   = @()
        FirewallRules = @()
    }
    $savedPath = Save-Backup $fakeState -Deep:$false -IsAdmin:$false -BackupDir $tmpBakDir -LatestPath $tmpLatest
    Assert-True (Test-Path $savedPath) 'Save-Backup 创建备份文件'
    Assert-True (Test-Path $tmpLatest) 'Save-Backup 更新 latest 备份'
    $bakJson = Get-Content $tmpLatest -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-Equal $bakJson.Version 2 'Save-Backup 输出有效 JSON v2'
    Assert-True (-not (Test-BackupNeedsAdmin $bakJson)) '非 Deep/非管理员 Save-Backup 不触发管理员还原需求'
    $kept = @(Get-ChildItem -Path $tmpBakDir -Filter 'backup-*.json' -File)
    Assert-Equal $kept.Count 20 ("Save-Backup 清理旧备份 (保留 20 份，实际 $($kept.Count) 份)")
} finally {
    Remove-Item -Path $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# 2.7 防火墙规则与 v1 备份兼容性断言
foreach ($ruleName in @('clashmiservice','verge-mihomo','flclashcore','sing-tun (D:\FlClash\FlClashCore.exe)','Clash Verge Service core (verge-mihomo.exe)')) {
    Assert-True ($ruleName -match $FwNamePattern) ("FwNamePattern 匹配 $ruleName")
}
$v1NullBak = [pscustomobject]@{
    WinInet       = @([pscustomobject]@{ Key = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; ProxyEnable = $null; ProxyServer = $null; AutoConfigURL = $null; ProxyOverride = $null; AutoDetect = $null })
    EnvVars       = @()
    WinHttp       = 'Direct access'
    TunAdapters   = @($null)
    FirewallRules = @()
}
Assert-True (-not (Test-BackupNeedsAdmin $v1NullBak)) 'Test-BackupNeedsAdmin 忽略 v1 备份中的 null 网卡数组'

Write-Host '=== 3. 只读 CLI 冒烟测试 ===' -ForegroundColor Cyan
$cleanupScript = Join-Path $here 'ProxyCleanup.ps1'
$installScript = Join-Path $here 'Install-Watcher.ps1'

$scanJsonOut = & $PS -NoProfile -ExecutionPolicy Bypass -File $cleanupScript -Scan -Json
$scanExit = $LASTEXITCODE
Assert-Equal $scanExit 0 'ProxyCleanup.ps1 -Scan -Json 退出码为 0'
$scanObj = ($scanJsonOut -join "`n") | ConvertFrom-Json
Assert-True ($null -ne $scanObj.WinInet) '-Scan -Json 包含 WinInet'
Assert-True ($null -ne $scanObj.WinHttp) '-Scan -Json 包含 WinHttp'
Assert-True ($null -ne $scanObj.PSObject.Properties['EnvVars']) '-Scan -Json 包含 EnvVars'
Assert-True ($null -ne $scanObj.PSObject.Properties['SuspiciousDns']) '-Scan -Json 包含 SuspiciousDns'

$null = & $PS -NoProfile -ExecutionPolicy Bypass -File $cleanupScript -Clean -DryRun
Assert-Equal $LASTEXITCODE 0 'ProxyCleanup.ps1 -Clean -DryRun 退出码为 0'

$null = & $PS -NoProfile -ExecutionPolicy Bypass -File $cleanupScript -Clean -Deep -DryRun
Assert-Equal $LASTEXITCODE 0 'ProxyCleanup.ps1 -Clean -Deep -DryRun 退出码为 0（不弹 UAC）'

$null = & $PS -NoProfile -ExecutionPolicy Bypass -File $cleanupScript -Clean -Restore -Quiet
Assert-Equal $LASTEXITCODE 2 'ProxyCleanup.ps1 -Clean -Restore 拒绝参数冲突（退出码 2）'

$null = & $PS -NoProfile -ExecutionPolicy Bypass -File $installScript -Status
Assert-Equal $LASTEXITCODE 0 'Install-Watcher.ps1 -Status 退出码为 0'

$cmdScript = Join-Path $here 'ProxyCleanup.cmd'
$prevOutEnc = [Console]::OutputEncoding
try {
    [Console]::OutputEncoding = [Text.Encoding]::UTF8
    $cmdOut = ("7`r`n`r`n0`r`n" | & cmd.exe /c "`"$cmdScript`"" 2>&1)
    $cmdExit = $LASTEXITCODE
} finally {
    [Console]::OutputEncoding = $prevOutEnc
}
$cmdText = ($cmdOut -join "`n")
Assert-Equal $cmdExit 0 'ProxyCleanup.cmd 菜单执行（7 查看状态 -> 0 退出）退出码为 0'
Assert-True ($cmdText -match '启动项：') 'ProxyCleanup.cmd 菜单输出包含启动项状态'
Assert-True ($cmdText -notmatch 'is not recognized|不是内部或外部命令') 'ProxyCleanup.cmd 执行无批处理语法/截断错误'

Write-Host ''
Write-Host ("全部自检通过！共 {0} 项断言。" -f $script:Passed) -ForegroundColor Green
exit 0
