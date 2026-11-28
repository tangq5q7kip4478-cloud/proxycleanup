<#
.SYNOPSIS
    ProxyCleanup —— 关闭代理后清理系统里残留的“代理痕迹”。

.DESCRIPTION
    代理软件（FlClash / Clash Verge / mihomo / sing-box …）退出时，往往只关掉自己的进程，
    却把下面这些留在系统里。腾讯 ACE 等反作弊/风控组件会读取其中一部分，从而判定“使用了代理”：

      1. WinINET 系统代理（注册表 ProxyEnable / ProxyServer / ProxyOverride / AutoConfigURL 及 Connections 二进制缓存）
      2. WinHTTP 代理（64 位与 32 位 netsh winhttp，独立于上面的 IE 设置）
      3. 用户/机器级 HTTP_PROXY / HTTPS_PROXY 等环境变量
      4. DNS 缓存（含被代理改写过的解析结果）
      5. 残留的代理进程、TUN 虚拟网卡（白名单排除合法加速器/VPN）、代理软件留下的防火墙规则

    本工具先备份，再逐项清理，最后复核。

.PARAMETER Scan
    只体检，不修改任何东西（默认行为）。

.PARAMETER Clean
    清理系统代理设置、环境变量、DNS 缓存（不需要管理员）。

.PARAMETER Deep
    在 Clean 基础上再清理：WinHTTP、残留代理进程、属于代理工具的 TUN 网卡、代理软件的防火墙规则（需要管理员）。

.PARAMETER Restore
    用最近一次备份还原代理设置。

.PARAMETER DryRun
    只打印“将要做什么”，不实际修改。

.PARAMETER NoElevate
    即使需要管理员也不弹 UAC，只做当前权限能做的事。

.EXAMPLE
    .\ProxyCleanup.ps1
    体检。

.EXAMPLE
    .\ProxyCleanup.ps1 -Clean -Deep
    关闭代理后做一次完整清理。

.EXAMPLE
    .\ProxyCleanup.ps1 -Restore
    还原上一次清理前的状态。
#>
[CmdletBinding()]
param(
    [switch]$Scan,
    [switch]$Clean,
    [switch]$Deep,
    [switch]$Restore,
    [switch]$DryRun,
    [switch]$NoElevate,
    [switch]$Quiet,
    [switch]$Json,
    # 内部用：表示已经提权过，避免无限递归
    [switch]$Elevated,
    # 内部用：提权子进程把输出写到临时文件由父进程回放
    [string]$RelayFile
)

$ErrorActionPreference = 'Stop'

if ($Json) { $Quiet = $true }

# ---------------------------------------------------------------- 基础配置
$PS       = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$LocalApp = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { [Environment]::GetFolderPath('LocalApplicationData') }
$AppDir   = Join-Path $LocalApp 'ProxyCleanup'
$LogFile  = Join-Path $AppDir 'cleanup.log'
$BakDir   = Join-Path $AppDir 'backups'

$EnvNamePattern   = '^(HTTP|HTTPS|ALL|NO|FTP|SOCKS)_PROXY$'
$ProxyProcPattern = '^(FlClash|FlClashCore|FlClashHelperService|FlClashHelper|clash|clash-verge|clash-verge-service|verge-mihomo|verge-mihomo-alpha|Clash for Windows|clash-nyanpasu|nyanpasu-mihomo|clash-rs|ClashMi|clashmi|clashmiservice|mihomo|Mihomo Party|mihomo-party|sing-box|singbox|v2rayN|v2ray|xray|Netch|nekoray|nekobox|nekobox_core|Hiddify|HiddifyCli|hysteria|tuic|Shadowsocks|sslocal)$'
$TunExcludePattern = 'tailscale|zerotier|warp|cloudflare|sangfor|easyconnect|anyconnect|fortinet|globalprotect|pulse|cisco|openvpn|nord|mullvad|proton|uu|netease|xunyou|leigod|qiyou|biubiu|tengxun|tencent|wegame'
$TunNamePattern    = 'flclash|clashmi|clash|mihomo|verge|sing-?tun|sing-?box|v2ray|xray|nekobox|nekoray|hiddify|nyanpasu|tun2socks|metacubex|^utun\d*$|^meta$'
$TunDescPattern    = 'wintun|win-tun|mihomo|clash|sing-?tun|sing-?box|tun2socks'
$FwNamePattern     = 'flclash|clash[\s._-]?(verge|meta|nyanpasu|for windows|rs|core|mi|service)|clashmi|^clash(\.exe)?$|mihomo|verge-mihomo|sing-?tun|sing-?box|v2rayn?|xray|nekoray|nekobox|hiddify|nyanpasu|netch'

$WinInetTargets = @(
    [pscustomobject]@{ Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; Hive = '用户' },
    [pscustomobject]@{ Key = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; Hive = '本机' }
)
if (Test-Path 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings') {
    $WinInetTargets += [pscustomobject]@{ Key = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings'; Hive = '本机(32位)' }
}

$WinHttpTargets = @(
    [pscustomobject]@{
        Arch  = '64位'
        Key   = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections'
        Netsh = "$env:SystemRoot\System32\netsh.exe"
    }
)
if (Test-Path "$env:SystemRoot\SysWOW64\netsh.exe") {
    $WinHttpTargets += [pscustomobject]@{
        Arch  = '32位'
        Key   = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\Connections'
        Netsh = "$env:SystemRoot\SysWOW64\netsh.exe"
    }
}

function Write-Log([string]$msg) {
    try {
        if (-not (Test-Path $AppDir)) { New-Item -ItemType Directory -Path $AppDir -Force | Out-Null }
        if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 1MB)) {
            Move-Item -Path $LogFile -Destination "$LogFile.old" -Force
        }
        $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
        Add-Content -Path $LogFile -Value $line -Encoding UTF8
    } catch { }
}

function Say([string]$msg, [string]$color = 'Gray') {
    if ($Quiet) { return }
    if ($RelayFile) {
        try { Add-Content -Path $RelayFile -Value ("{0}`t{1}" -f $color, $msg) -Encoding UTF8 } catch { }
    } else {
        Write-Host $msg -ForegroundColor $color
    }
}

function Write-JsonOut($obj) {
    $jsonText = $obj | ConvertTo-Json -Depth 6 -Compress
    if ($RelayFile) {
        Set-Content -Path $RelayFile -Value $jsonText -Encoding UTF8
    } else {
        Write-Output $jsonText
    }
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal $id
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-RegValue($path, $name) {
    try { (Get-ItemProperty -Path $path -Name $name -ErrorAction Stop).$name } catch { $null }
}

function Get-RegValueKind($path, $name) {
    try { return (Get-Item -Path $path -ErrorAction Stop).GetValueKind($name).ToString() } catch { return $null }
}

function Test-TunAdapterMatch([string]$name, [string]$desc) {
    if (($name -match $TunExcludePattern) -or ($desc -match $TunExcludePattern)) { return $false }
    if (($name -match $TunNamePattern) -or ($desc -match $TunDescPattern)) { return $true }
    return $false
}

function Get-ConnBlobInfo([byte[]]$bytes) {
    if ($null -eq $bytes -or $bytes.Length -lt 24) { return $null }
    try {
        $ver = [BitConverter]::ToUInt32($bytes, 0)
        $cnt = [BitConverter]::ToUInt32($bytes, 4)
        $flg = [BitConverter]::ToUInt32($bytes, 8)
        $pos = 12

        if ($pos + 4 -gt $bytes.Length) { return $null }
        $l1 = [BitConverter]::ToInt32($bytes, $pos); $pos += 4
        if ($l1 -lt 0 -or ($pos + $l1) -gt $bytes.Length) { return $null }
        $s1 = if ($l1 -gt 0) { [Text.Encoding]::ASCII.GetString($bytes, $pos, $l1) } else { '' }
        $pos += $l1

        if ($pos + 4 -gt $bytes.Length) { return $null }
        $l2 = [BitConverter]::ToInt32($bytes, $pos); $pos += 4
        if ($l2 -lt 0 -or ($pos + $l2) -gt $bytes.Length) { return $null }
        $s2 = if ($l2 -gt 0) { [Text.Encoding]::ASCII.GetString($bytes, $pos, $l2) } else { '' }
        $pos += $l2

        if ($pos + 4 -gt $bytes.Length) { return $null }
        $l3 = [BitConverter]::ToInt32($bytes, $pos); $pos += 4
        if ($l3 -lt 0 -or ($pos + $l3) -gt $bytes.Length) { return $null }
        $s3 = if ($l3 -gt 0) { [Text.Encoding]::ASCII.GetString($bytes, $pos, $l3) } else { '' }

        $dirty = ((($flg -band 0x06) -ne 0) -or [bool]$s1 -or [bool]$s2 -or [bool]$s3)
        return [pscustomobject]@{
            Version      = $ver
            Counter      = $cnt
            Flags        = $flg
            ProxyOn      = (($flg -band 0x02) -ne 0)
            PacOn        = (($flg -band 0x04) -ne 0)
            AutoDetectOn = (($flg -band 0x08) -ne 0)
            Server       = $s1
            Override     = $s2
            Pac          = $s3
            Dirty        = $dirty
        }
    } catch {
        return $null
    }
}

function New-DirectConnBlob([byte[]]$existing, [bool]$clearAutoDetect) {
    [uint32]$ver = 0x46
    [uint32]$cnt = 1
    [uint32]$oldFlags = 1
    if ($null -ne $existing -and $existing.Length -ge 12) {
        $v = [BitConverter]::ToUInt32($existing, 0)
        if ($v -ne 0) { $ver = $v }
        $cnt = [BitConverter]::ToUInt32($existing, 4) + 1
        $oldFlags = [BitConverter]::ToUInt32($existing, 8)
    }
    [uint32]$maskProxy = ([uint32]::MaxValue - [uint32]0x06)
    [uint32]$maskAd    = ([uint32]::MaxValue - [uint32]0x08)
    [uint32]$newFlags = (($oldFlags -band $maskProxy) -bor [uint32]0x01)
    if ($clearAutoDetect) {
        $newFlags = ($newFlags -band $maskAd)
    }

    $buf = New-Object byte[] 56
    [Array]::Copy([BitConverter]::GetBytes($ver), 0, $buf, 0, 4)
    [Array]::Copy([BitConverter]::GetBytes($cnt), 0, $buf, 4, 4)
    [Array]::Copy([BitConverter]::GetBytes($newFlags), 0, $buf, 8, 4)
    return ,$buf
}

function Get-WinHttpBlobInfo([byte[]]$bytes) {
    if ($null -eq $bytes -or $bytes.Length -lt 20) {
        return [pscustomobject]@{ Direct = $true; Flags = [uint32]1; Proxy = ''; Bypass = '' }
    }
    try {
        $flg = [BitConverter]::ToUInt32($bytes, 8)
        $pos = 12
        $proxy = ''
        $bypass = ''
        if ($pos + 4 -le $bytes.Length) {
            $l1 = [BitConverter]::ToInt32($bytes, $pos); $pos += 4
            if ($l1 -ge 0 -and ($pos + $l1) -le $bytes.Length) {
                if ($l1 -gt 0) { $proxy = [Text.Encoding]::ASCII.GetString($bytes, $pos, $l1) }
                $pos += $l1
                if ($pos + 4 -le $bytes.Length) {
                    $l2 = [BitConverter]::ToInt32($bytes, $pos); $pos += 4
                    if ($l2 -gt 0 -and ($pos + $l2) -le $bytes.Length) {
                        $bypass = [Text.Encoding]::ASCII.GetString($bytes, $pos, $l2)
                    }
                }
            }
        }
        $direct = ((($flg -band 0x06) -eq 0) -and (-not $proxy))
        return [pscustomobject]@{
            Direct = $direct
            Flags  = $flg
            Proxy  = $proxy
            Bypass = $bypass
        }
    } catch {
        return [pscustomobject]@{ Direct = $true; Flags = [uint32]1; Proxy = ''; Bypass = '' }
    }
}

function Get-ProxyPortsFromWinInet($winInetItems) {
    $ports = New-Object System.Collections.Generic.List[int]
    foreach ($c in $winInetItems) {
        foreach ($sv in @($c.Server, $c.BlobServer)) {
            if (-not $sv) { continue }
            foreach ($m in [regex]::Matches([string]$sv, ':(\d+)')) {
                $p = [int]$m.Groups[1].Value
                if ($p -ge 1 -and $p -le 65535) { $ports.Add($p) }
            }
        }
        foreach ($pac in @($c.Pac, $c.BlobPac)) {
            if (-not $pac) { continue }
            if ($pac -match '127\.0\.0\.1|localhost|\[::1\]') {
                foreach ($m in [regex]::Matches([string]$pac, ':(\d+)')) {
                    $p = [int]$m.Groups[1].Value
                    if ($p -ge 1 -and $p -le 65535) { $ports.Add($p) }
                }
            }
        }
    }
    return @($ports | Sort-Object -Unique)
}

# 通知 WinINET 设置已变（否则浏览器/部分程序会继续用缓存里的旧代理）
function Update-WinInet {
    if (-not ('WinInet.Native' -as [type])) {
        Add-Type -Namespace WinInet -Name Native -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("wininet.dll", CharSet = System.Runtime.InteropServices.CharSet.Auto, SetLastError = true)]
public static extern bool InternetSetOption(System.IntPtr hInternet, int dwOption, System.IntPtr lpBuffer, int dwBufferLength);
'@
    }
    [void][WinInet.Native]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
    [void][WinInet.Native]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)  # INTERNET_OPTION_REFRESH
}

# ---------------------------------------------------------------- 体检
function Get-State {
    $state = [ordered]@{}

    $cur = @()
    foreach ($t in $WinInetTargets) {
        $k = $t.Key
        if (-not (Test-Path $k)) { continue }
        $en  = Get-RegValue $k 'ProxyEnable'
        $sv  = Get-RegValue $k 'ProxyServer'
        $pac = Get-RegValue $k 'AutoConfigURL'
        $ovr = Get-RegValue $k 'ProxyOverride'
        $ad  = Get-RegValue $k 'AutoDetect'

        $connKey = Join-Path $k 'Connections'
        $blob    = Get-ConnBlobInfo (Get-RegValue $connKey 'DefaultConnectionSettings')
        $legBlob = Get-ConnBlobInfo (Get-RegValue $connKey 'SavedLegacySettings')

        $enabled   = [bool]($en -eq 1)
        $blobDirty = if ($blob) { [bool]$blob.Dirty } else { $false }
        $legDirty  = if ($legBlob) { [bool]$legBlob.Dirty } else { $false }
        $hasRes    = $enabled -or [bool]$sv -or [bool]$pac -or [bool]$ovr -or $blobDirty -or $legDirty

        $cur += [pscustomobject]@{
            Key             = $k
            Hive            = $t.Hive
            Enabled         = $enabled
            Server          = $sv
            Pac             = $pac
            Override        = $ovr
            AutoDetect      = $ad
            BlobFlags       = if ($blob) { $blob.Flags } else { $null }
            BlobDirty       = $blobDirty
            BlobServer      = if ($blob) { $blob.Server } else { $null }
            BlobPac         = if ($blob) { $blob.Pac } else { $null }
            BlobAutoDetect  = if ($blob) { $blob.AutoDetectOn } else { $false }
            LegacyBlobDirty = $legDirty
            HasResidual     = $hasRes
        }
    }
    $state.WinInet = $cur

    $whList = @()
    foreach ($wt in $WinHttpTargets) {
        $rawBytes = Get-RegValue $wt.Key 'WinHttpSettings'
        $info = Get-WinHttpBlobInfo $rawBytes
        $whList += [pscustomobject]@{
            Arch   = $wt.Arch
            Direct = $info.Direct
            Proxy  = $info.Proxy
            Bypass = $info.Bypass
        }
    }
    $state.WinHttp = $whList
    $state.WinHttpDirect = (@($whList | Where-Object { -not $_.Direct }).Count -eq 0)

    $envFound = @()
    foreach ($scope in @('User','Machine')) {
        $vars = [Environment]::GetEnvironmentVariables($scope)
        foreach ($entry in $vars.GetEnumerator()) {
            $name = [string]$entry.Key
            $val  = [string]$entry.Value
            if (($name -match $EnvNamePattern) -and $val) {
                $envFound += [pscustomobject]@{ Name = $name; Scope = $scope; Value = $val }
            }
        }
    }
    $state.EnvVars = @($envFound | Sort-Object Scope, Name)

    $ports = Get-ProxyPortsFromWinInet $cur
    $listeners = @()
    foreach ($p in $ports) {
        $conns = @()
        try { $conns = @(Get-NetTCPConnection -State Listen -LocalPort $p -ErrorAction SilentlyContinue) } catch { $conns = @() }
        foreach ($c in $conns) {
            $pname = $null
            try { $pname = (Get-Process -Id $c.OwningProcess -ErrorAction Stop).ProcessName } catch { }
            $listeners += [pscustomobject]@{
                Port          = $c.LocalPort
                OwningProcess = $c.OwningProcess
                ProcessName   = $pname
                LocalAddress  = $c.LocalAddress
            }
        }
    }
    $state.ProxyPorts = $ports
    $state.Listeners  = $listeners

    $procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $ProxyProcPattern })
    $state.Processes = @($procs | Select-Object ProcessName, Id, SessionId, Path)

    $tun = @()
    try {
        $tun = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue |
                 Where-Object { ($_.Status -ne 'Not Present') -and (Test-TunAdapterMatch $_.Name $_.InterfaceDescription) })
    } catch { $tun = @() }
    $state.TunAdapters = @($tun | Select-Object Name, InterfaceDescription, Status, ifIndex)

    $fw = @()
    try {
        $fw = @(Get-NetFirewallRule -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName -match $FwNamePattern })
    } catch { $fw = @() }
    $state.FirewallRules = @($fw | Select-Object Name, DisplayName, Direction, Action, Enabled, Profile)

    # 诊断：物理网卡是否残留 TUN 代理改写过的 DNS（仅提示，不自动改动）
    $susDns = @()
    $upNics = @()
    try {
        $upNics = @(Get-NetAdapter -ErrorAction SilentlyContinue |
                    Where-Object { $_.Status -eq 'Up' -and -not (Test-TunAdapterMatch $_.Name $_.InterfaceDescription) })
    } catch { $upNics = @() }
    foreach ($nic in $upNics) {
        $dns = @()
        try { $dns = @(Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue) } catch { $dns = @() }
        foreach ($d in $dns) {
            $bad = @($d.ServerAddresses | Where-Object { $_ -match '^198\.18\.|^127\.0\.0\.1$' })
            if ($bad.Count -gt 0) {
                $susDns += [pscustomobject]@{
                    InterfaceAlias = $nic.Name
                    Servers        = @($d.ServerAddresses)
                }
            }
        }
    }
    $state.SuspiciousDns = $susDns

    $state.IsAdmin = Test-Admin
    return $state
}

function Show-State($s) {
    Say ''
    Say '================ 代理残留体检 ================' 'Cyan'

    Say '系统代理（WinINET，浏览器/大部分程序用的就是这个）：'
    foreach ($c in $s.WinInet) {
        if ($c.Enabled) {
            $msg = if ($c.Server) { "已开启 → $($c.Server)" } elseif ($c.Pac) { '已开启（PAC 自动配置）' } else { '已开启（未填服务器）' }
            Say ("  [{0}] {1}" -f $c.Hive, $msg) 'Yellow'
        } elseif ($c.Pac) {
            Say ("  [{0}] 未启用手动代理，但配置了 PAC 自动配置" -f $c.Hive) 'Yellow'
        } elseif ($c.Server -or $c.Override) {
            Say ("  [{0}] 未开启，但残留地址/绕过列表 ({1})" -f $c.Hive, $c.Server) 'Yellow'
        } else {
            Say ("  [{0}] 未开启" -f $c.Hive) 'Green'
        }

        if ($c.Pac) { Say ("        PAC: {0}" -f $c.Pac) 'Yellow' }
        if (($c.BlobDirty -or $c.LegacyBlobDirty) -and (-not $c.Enabled) -and (-not $c.Pac)) {
            $extra = if ($c.BlobServer) { " → $($c.BlobServer)" } elseif ($c.BlobPac) { " → PAC: $($c.BlobPac)" } else { '' }
            Say ("        连接缓存残留（Connections 二进制标记未清{0}）" -f $extra) 'Yellow'
        }
    }

    if ($s.WinHttpDirect) {
        Say 'WinHTTP：直连（干净）' 'Green'
    } else {
        Say 'WinHTTP：配置了代理（独立于 IE 设置，netsh 才能看到）' 'Yellow'
        foreach ($w in @($s.WinHttp | Where-Object { -not $_.Direct })) {
            Say ("  [{0}] {1}" -f $w.Arch, $w.Proxy) 'Yellow'
        }
    }

    if ($s.EnvVars.Count -eq 0) { Say '代理环境变量：无' 'Green' }
    else {
        Say '代理环境变量：'
        $s.EnvVars | ForEach-Object { Say ("  {0} ({1}) = {2}" -f $_.Name, $_.Scope, $_.Value) 'Yellow' }
    }

    if ($s.ProxyPorts.Count -gt 0) {
        $alive = @($s.Listeners).Count
        if ($alive -gt 0) {
            $names = @($s.Listeners | ForEach-Object { if ($_.ProcessName) { $_.ProcessName } else { "PID:$($_.OwningProcess)" } } | Select-Object -Unique) -join ','
            Say ("代理端口 {0}：有 {1} 个监听（{2}）" -f ($s.ProxyPorts -join ','), $alive, $names) 'Green'
        } else {
            Say ('代理端口 {0}：没有监听（典型的“设置还在、代理已关”）' -f ($s.ProxyPorts -join ',')) 'Yellow'
        }
    }

    if (@($s.Processes).Count -eq 0) { Say '代理进程：无' 'Green' }
    else {
        $pText = (@($s.Processes | ForEach-Object {
            $tag = if ($_.SessionId -eq 0) { '[服务]' } else { '' }
            "$($_.ProcessName)($($_.Id))$tag"
        }) -join ', ')
        Say ('代理进程：' + $pText) 'Yellow'
    }

    if (@($s.TunAdapters).Count -eq 0) { Say 'TUN 虚拟网卡：无' 'Green' }
    else {
        Say 'TUN 虚拟网卡：'
        foreach ($a in $s.TunAdapters) {
            $col = if ($a.Status -in @('Up','Disconnected')) { 'Yellow' } else { 'DarkGray' }
            Say ("  {0}  [{1}]  {2}" -f $a.Name, $a.InterfaceDescription, $a.Status) $col
        }
    }

    if (@($s.FirewallRules).Count -eq 0) { Say '代理软件防火墙规则：无' 'Green' }
    else { Say ("代理软件防火墙规则：{0} 条" -f @($s.FirewallRules).Count) 'Yellow' }

    if (@($s.SuspiciousDns).Count -gt 0) {
        $dText = (@($s.SuspiciousDns | ForEach-Object { "$($_.InterfaceAlias)=$(($_.Servers -join ','))" }) -join '；')
        Say ("网卡 DNS 异常（可能是 TUN 代理遗留，如断网请改回自动获取）：{0}" -f $dText) 'Yellow'
    }

    Say ("管理员权限：{0}" -f $(if ($s.IsAdmin) { '是' } else { '否（深度清理需要）' })) 'DarkGray'
    Say '==============================================' 'Cyan'
}

# ---------------------------------------------------------------- 备份 / 还原
function Test-HasProxyTrace($s, [bool]$deep) {
    foreach ($c in $s.WinInet) {
        if ($c.HasResidual) { return $true }
        if ($deep -and ($c.AutoDetect -or $c.BlobAutoDetect)) { return $true }
    }
    if (-not $s.WinHttpDirect) { return $true }
    if ($s.EnvVars.Count -gt 0) { return $true }
    if ($deep) {
        if (@($s.TunAdapters | Where-Object { $_.Status -in @('Up','Disconnected') }).Count -gt 0) { return $true }
        if (@($s.FirewallRules).Count -gt 0) { return $true }
    }
    return $false
}

function Save-Backup($s, [bool]$Deep = $false, [bool]$IsAdmin = (Test-Admin), [string]$BackupDir = $BakDir, [string]$LatestPath = (Join-Path $AppDir 'backup-latest.json')) {
    if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null }
    $latestDir = Split-Path -Parent $LatestPath
    if ($latestDir -and -not (Test-Path $latestDir)) { New-Item -ItemType Directory -Path $latestDir -Force | Out-Null }

    $bak = [ordered]@{
        Version       = 2
        Time          = (Get-Date).ToString('o')
        WinInet       = @()
        EnvVars       = @()
        WinHttp       = @()
        TunAdapters   = @()
        FirewallRules = @()
    }

    foreach ($t in $WinInetTargets) {
        $k = $t.Key
        if (-not (Test-Path $k)) { continue }
        if ($k -like 'HKLM*' -and -not $IsAdmin) { continue }
        $connKey = Join-Path $k 'Connections'
        $defBytes = Get-RegValue $connKey 'DefaultConnectionSettings'
        $legBytes = Get-RegValue $connKey 'SavedLegacySettings'

        $bak.WinInet += [pscustomobject]@{
            Key                          = $k
            ProxyEnable                  = Get-RegValue $k 'ProxyEnable'
            ProxyServer                  = Get-RegValue $k 'ProxyServer'
            ProxyOverride                = Get-RegValue $k 'ProxyOverride'
            AutoConfigURL                = Get-RegValue $k 'AutoConfigURL'
            AutoDetect                   = Get-RegValue $k 'AutoDetect'
            AutoDetectType               = Get-RegValueKind $k 'AutoDetect'
            DefaultConnectionSettingsB64 = if ($defBytes) { [Convert]::ToBase64String([byte[]]$defBytes) } else { $null }
            SavedLegacySettingsB64       = if ($legBytes) { [Convert]::ToBase64String([byte[]]$legBytes) } else { $null }
        }
    }

    if ($IsAdmin) {
        $bak.EnvVars = @($s.EnvVars)
    } else {
        $bak.EnvVars = @($s.EnvVars | Where-Object { $_.Scope -eq 'User' })
    }

    if ($Deep -and $IsAdmin) {
        $bak.WinHttp = @($s.WinHttp)
        # 只记录当前启用的 TUN 网卡，避免还原时把原本禁用的网卡也拉起来
        $bak.TunAdapters = @($s.TunAdapters | Where-Object { $_.Status -in @('Up','Disconnected') } | ForEach-Object { $_.Name })

        $fwDetails = @()
        foreach ($r in $s.FirewallRules) {
            $prog = $null; $proto = $null; $lport = $null; $rport = $null
            try {
                $ruleObj = Get-NetFirewallRule -Name $r.Name -ErrorAction Stop
                $appFilter = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $ruleObj -ErrorAction SilentlyContinue
                if ($appFilter) { $prog = $appFilter.Program }
                $portFilter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $ruleObj -ErrorAction SilentlyContinue
                if ($portFilter) {
                    $proto = $portFilter.Protocol
                    $lport = if ($portFilter.LocalPort) { ($portFilter.LocalPort -join ',') } else { $null }
                    $rport = if ($portFilter.RemotePort) { ($portFilter.RemotePort -join ',') } else { $null }
                }
            } catch { }

            $fwDetails += [pscustomobject]@{
                Name        = $r.Name
                DisplayName = $r.DisplayName
                Direction   = [string]$r.Direction
                Action      = [string]$r.Action
                Enabled     = [string]$r.Enabled
                Profile     = [string]$r.Profile
                Program     = $prog
                Protocol    = $proto
                LocalPort   = $lport
                RemotePort  = $rport
            }
        }
        $bak.FirewallRules = $fwDetails
    }

    $path = Join-Path $BackupDir ('backup-{0}.json' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $bak | ConvertTo-Json -Depth 6 | Set-Content -Path $path -Encoding UTF8
    Copy-Item $path $LatestPath -Force

    # 保留最近 20 份备份
    $oldBaks = @(Get-ChildItem -Path $BackupDir -Filter 'backup-*.json' -File -ErrorAction SilentlyContinue |
                 Sort-Object LastWriteTime -Descending | Select-Object -Skip 20)
    foreach ($ob in $oldBaks) {
        Remove-Item -Path $ob.FullName -Force -ErrorAction SilentlyContinue
    }

    Write-Log "BACKUP $path"
    return $path
}

function Test-BackupNeedsAdmin($b) {
    if ($null -eq $b) { return $false }
    foreach ($item in @($b.WinInet)) {
        if ($item.Key -like 'HKLM*') {
            if (($item.ProxyEnable -eq 1) -or $item.ProxyServer -or $item.AutoConfigURL -or $item.ProxyOverride -or ($null -ne $item.AutoDetect -and $item.AutoDetect -ne '') -or $item.DefaultConnectionSettingsB64) {
                return $true
            }
        }
    }
    if (@($b.EnvVars | Where-Object { $_.Scope -eq 'Machine' }).Count -gt 0) { return $true }
    if ($b.WinHttp -is [array] -or $b.WinHttp -is [System.Management.Automation.PSCustomObject]) {
        if (@($b.WinHttp | Where-Object { -not $_.Direct }).Count -gt 0) { return $true }
    }
    if (@($b.TunAdapters | Where-Object { $_ }).Count -gt 0) { return $true }
    if (@($b.FirewallRules | Where-Object { $_ }).Count -gt 0) { return $true }
    return $false
}

function Restore-ConnBlob([string]$connKey, [string]$propName, [string]$b64) {
    if (-not $b64) { return }
    try {
        $bytes = [Convert]::FromBase64String($b64)
        if ($bytes.Length -ge 8) {
            $curBytes = Get-RegValue $connKey $propName
            $curInfo = Get-ConnBlobInfo $curBytes
            $bakInfo = Get-ConnBlobInfo $bytes
            $nextCnt = if ($curInfo -and $bakInfo) {
                [uint32]([Math]::Max([int64]$curInfo.Counter, [int64]$bakInfo.Counter) + 1)
            } elseif ($curInfo) {
                [uint32]($curInfo.Counter + 1)
            } else {
                [uint32]([BitConverter]::ToUInt32($bytes, 4) + 1)
            }
            [Array]::Copy([BitConverter]::GetBytes($nextCnt), 0, $bytes, 4, 4)
        }
        if (-not (Test-Path $connKey)) { New-Item -Path $connKey -Force | Out-Null }
        New-ItemProperty -Path $connKey -Name $propName -Value $bytes -PropertyType Binary -Force | Out-Null
    } catch { }
}

function Restore-Backup {
    $path = Join-Path $AppDir 'backup-latest.json'
    if (-not (Test-Path $path)) { Say '没有找到备份文件，无法还原。' 'Red'; return [pscustomobject]@{ Ok = $false; Missing = $true; Skipped = @() } }
    $b = Get-Content $path -Raw -Encoding UTF8 | ConvertFrom-Json
    $isAdmin = Test-Admin
    $skipped = New-Object System.Collections.ArrayList

    foreach ($item in @($b.WinInet)) {
        $k = $item.Key
        if (-not $k -or -not (Test-Path $k)) { continue }
        if ($k -like 'HKLM*' -and -not $isAdmin) {
            [void]$skipped.Add("HKLM 系统代理（需要管理员）")
            continue
        }
        if ($null -ne $item.ProxyEnable -and $item.ProxyEnable -ne '') {
            New-ItemProperty -Path $k -Name ProxyEnable -Value ([int]$item.ProxyEnable) -PropertyType DWord -Force | Out-Null
        }
        foreach ($pair in @(@('ProxyServer',$item.ProxyServer), @('ProxyOverride',$item.ProxyOverride), @('AutoConfigURL',$item.AutoConfigURL))) {
            if ($pair[1]) {
                New-ItemProperty -Path $k -Name $pair[0] -Value ([string]$pair[1]) -PropertyType String -Force | Out-Null
            } else {
                Remove-ItemProperty -Path $k -Name $pair[0] -Force -ErrorAction SilentlyContinue
            }
        }
        if ($null -ne $item.AutoDetect -and $item.AutoDetect -ne '') {
            $kind = if ($item.AutoDetectType) { $item.AutoDetectType } elseif ($item.AutoDetect -in @(0,1,'0','1')) { 'DWord' } else { 'String' }
            if ($kind -eq 'DWord') {
                New-ItemProperty -Path $k -Name AutoDetect -Value ([int]$item.AutoDetect) -PropertyType DWord -Force | Out-Null
            } else {
                New-ItemProperty -Path $k -Name AutoDetect -Value ([string]$item.AutoDetect) -PropertyType String -Force | Out-Null
            }
        } else {
            Remove-ItemProperty -Path $k -Name AutoDetect -Force -ErrorAction SilentlyContinue
        }

        $connKey = Join-Path $k 'Connections'
        if ($item.PSObject.Properties['DefaultConnectionSettingsB64']) {
            Restore-ConnBlob $connKey 'DefaultConnectionSettings' $item.DefaultConnectionSettingsB64
        }
        if ($item.PSObject.Properties['SavedLegacySettingsB64']) {
            Restore-ConnBlob $connKey 'SavedLegacySettings' $item.SavedLegacySettingsB64
        }
    }
    Update-WinInet

    foreach ($e in @($b.EnvVars)) {
        if ($e.Scope -eq 'Machine' -and -not $isAdmin) {
            [void]$skipped.Add("机器级环境变量 $($e.Name)（需要管理员）")
            continue
        }
        [Environment]::SetEnvironmentVariable($e.Name, $e.Value, $e.Scope)
        if ($e.Scope -eq 'User') { Set-Item -Path ("Env:{0}" -f $e.Name) -Value $e.Value -ErrorAction SilentlyContinue }
    }

    # 还原 WinHTTP
    if ($b.WinHttp -isnot [string]) {
        foreach ($w in @($b.WinHttp)) {
            if ($null -eq $w) { continue }
            $arch = if ($w.Arch) { $w.Arch } else { '64位' }
            $wt = $WinHttpTargets | Where-Object { $_.Arch -eq $arch } | Select-Object -First 1
            if (-not $wt) { continue }
            if (-not $isAdmin) {
                if (-not $w.Direct) { [void]$skipped.Add("WinHTTP($arch)（需要管理员）") }
                continue
            }
            if ($w.Direct) {
                & $wt.Netsh winhttp reset proxy | Out-Null
            } elseif ($w.Proxy) {
                $nArgs = @('winhttp', 'set', 'proxy', "proxy-server=$($w.Proxy)")
                if ($w.Bypass) { $nArgs += "bypass-list=$($w.Bypass)" }
                & $wt.Netsh @nArgs | Out-Null
            }
            if ($LASTEXITCODE -ne 0) { [void]$skipped.Add("WinHTTP($arch) 还原失败") }
        }
    }

    # 还原防火墙规则（既支持旧版字符串，也支持新版完整规则重建）
    foreach ($r in @($b.FirewallRules)) {
        if (-not $r) { continue }
        if (-not $isAdmin) {
            [void]$skipped.Add('防火墙规则（需要管理员）')
            break
        }
        if ($r -is [string]) {
            Enable-NetFirewallRule -DisplayName $r -ErrorAction SilentlyContinue
            continue
        }
        if ($r.Name) {
            $existing = Get-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue
            if ($existing) {
                Enable-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue
            } else {
                try {
                    $params = @{
                        Name        = $r.Name
                        DisplayName = $r.DisplayName
                        Direction   = $r.Direction
                        Action      = $r.Action
                        Enabled     = $r.Enabled
                    }
                    if ($r.Profile -and $r.Profile -ne 'Any') {
                        $params.Profile = @($r.Profile -split ',\s*' | Where-Object { $_ })
                    }
                    if ($r.Program -and $r.Program -ne 'Any') { $params.Program = $r.Program }
                    if ($r.Protocol -and $r.Protocol -ne 'Any') { $params.Protocol = $r.Protocol }
                    if ($r.Protocol -in @('TCP','UDP')) {
                        if ($r.LocalPort -and $r.LocalPort -ne 'Any') { $params.LocalPort = @($r.LocalPort -split ',\s*') }
                        if ($r.RemotePort -and $r.RemotePort -ne 'Any') { $params.RemotePort = @($r.RemotePort -split ',\s*') }
                    }
                    New-NetFirewallRule @params -ErrorAction Stop | Out-Null
                } catch {
                    [void]$skipped.Add("重建防火墙规则 $($r.DisplayName) 失败")
                }
            }
        }
    }

    # 还原 TUN 网卡
    foreach ($a in @($b.TunAdapters)) {
        if (-not $a) { continue }
        if (-not $isAdmin) { [void]$skipped.Add("启用网卡 $a（需要管理员）"); continue }
        try { Enable-NetAdapter -Name $a -Confirm:$false -ErrorAction Stop } catch { [void]$skipped.Add("启用网卡 $a 失败") }
    }

    if ($skipped.Count -gt 0) {
        Write-Log ('RESTORE partial: ' + ($skipped -join '; '))
        Say ('部分还原，已跳过：' + ($skipped -join '；')) 'Yellow'
    } else {
        Write-Log 'RESTORE done'
    }
    Say ('已还原：' + $path) 'Green'
    return [pscustomobject]@{ Ok = ($skipped.Count -eq 0); Missing = $false; Skipped = @($skipped) }
}

# ---------------------------------------------------------------- 清理
function Invoke-Cleanup([switch]$DeepClean) {
    $actions = New-Object System.Collections.ArrayList
    $failed  = New-Object System.Collections.ArrayList
    $skippedDeep = $false

    function Act([string]$what) {
        [void]$actions.Add($what)
        Say ("  · " + $what) 'DarkGray'
        if (-not $DryRun) { Write-Log ("ACT  " + $what) }
    }

    # 1. WinINET
    $touchedWinInet = @()
    foreach ($t in $WinInetTargets) {
        $k = $t.Key
        if (-not (Test-Path $k)) { continue }
        $hive = if ($k -like 'HKCU*') { 'HKCU' } else { 'HKLM' }
        $en = Get-RegValue $k 'ProxyEnable'
        $connKey = Join-Path $k 'Connections'
        $blob    = Get-ConnBlobInfo (Get-RegValue $connKey 'DefaultConnectionSettings')
        $legBlob = Get-ConnBlobInfo (Get-RegValue $connKey 'SavedLegacySettings')
        $ad = Get-RegValue $k 'AutoDetect'

        $hasStuff = ($en -eq 1) -or
                    (Get-RegValue $k 'ProxyServer') -or
                    (Get-RegValue $k 'AutoConfigURL') -or
                    (Get-RegValue $k 'ProxyOverride') -or
                    ($blob -and $blob.Dirty) -or
                    ($legBlob -and $legBlob.Dirty) -or
                    ($DeepClean -and (($null -ne $ad -and $ad -ne 0 -and $ad -ne '0') -or ($blob -and $blob.AutoDetectOn)))

        if (-not $hasStuff) { continue }
        if (($hive -eq 'HKLM') -and (-not (Test-Admin))) {
            [void]$failed.Add("$($t.Hive) 系统代理（需要管理员）")
            continue
        }

        $touchedWinInet += $t
        if ($en -ne 0) { Act "$($t.Hive) 关闭系统代理（ProxyEnable=0）" }
        if (-not $DryRun) { New-ItemProperty -Path $k -Name ProxyEnable -Value 0 -PropertyType DWord -Force | Out-Null }

        foreach ($name in @('ProxyServer','AutoConfigURL')) {
            if (Get-RegValue $k $name) {
                Act "$($t.Hive) 删除 $name"
                if (-not $DryRun) { Remove-ItemProperty -Path $k -Name $name -Force -ErrorAction SilentlyContinue }
            }
        }
        if (Get-RegValue $k 'ProxyOverride') {
            Act "$($t.Hive) 删除 ProxyOverride（绕过列表）"
            if (-not $DryRun) { Remove-ItemProperty -Path $k -Name 'ProxyOverride' -Force -ErrorAction SilentlyContinue }
        }
        if ($DeepClean -and $null -ne $ad -and $ad -ne 0 -and $ad -ne '0') {
            Act "$($t.Hive) 关闭自动检测设置（AutoDetect=0）"
            if (-not $DryRun) { New-ItemProperty -Path $k -Name AutoDetect -Value 0 -PropertyType DWord -Force | Out-Null }
        }
    }

    if (-not $DryRun -and $touchedWinInet.Count -gt 0) {
        Update-WinInet
        # WinINET 有时不刷新 SavedLegacySettings 或 PAC/AutoDetect 残留位，核对后直接覆写为干净直连 blob
        $rewroteBlob = $false
        foreach ($t in $touchedWinInet) {
            $connKey = Join-Path $t.Key 'Connections'
            foreach ($prop in @('DefaultConnectionSettings','SavedLegacySettings')) {
                $raw = Get-RegValue $connKey $prop
                $info = Get-ConnBlobInfo $raw
                if ($info -and ($info.Dirty -or ($DeepClean -and $info.AutoDetectOn))) {
                    $cleanBlob = New-DirectConnBlob $raw ([bool]$DeepClean)
                    if (-not (Test-Path $connKey)) { New-Item -Path $connKey -Force | Out-Null }
                    New-ItemProperty -Path $connKey -Name $prop -Value $cleanBlob -PropertyType Binary -Force | Out-Null
                    Act "$($t.Hive) 清理连接缓存 $prop"
                    $rewroteBlob = $true
                }
            }
        }
        if ($rewroteBlob) { Update-WinInet }
    }

    # 2. 环境变量
    foreach ($scope in @('User','Machine')) {
        $vars = [Environment]::GetEnvironmentVariables($scope)
        foreach ($entry in $vars.GetEnumerator()) {
            $n = [string]$entry.Key
            $v = [string]$entry.Value
            if (-not ($n -match $EnvNamePattern) -or -not $v) { continue }
            if ($scope -eq 'Machine' -and -not (Test-Admin)) {
                [void]$failed.Add("机器级环境变量 $n（需要管理员）")
                continue
            }
            Act "删除 $scope 级环境变量 $n"
            if (-not $DryRun) {
                [Environment]::SetEnvironmentVariable($n, $null, $scope)
                if ($scope -eq 'User') { Remove-Item "Env:$n" -ErrorAction SilentlyContinue }
            }
        }
    }

    # 3. DNS 缓存
    Act '刷新 DNS 缓存（ipconfig /flushdns）'
    if (-not $DryRun) {
        & ipconfig /flushdns | Out-Null
        if ($LASTEXITCODE -ne 0) { [void]$failed.Add('刷新 DNS 缓存失败') }
    }

    # 深度清理前先看一眼：如果交互式代理程序刚刚才起来（<15 秒），说明是你在重新打开它，
    # 这时候去停 WinHTTP / 禁 TUN / 删防火墙规则只会把刚起来的代理弄坏，整段跳过。
    $freshProxies = @()
    if ($DeepClean) {
        foreach ($fp in @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $ProxyProcPattern -and $_.SessionId -ne 0 })) {
            $age = $null
            try { $age = ((Get-Date) - $fp.StartTime).TotalSeconds } catch { $age = $null }
            if ($null -ne $age -and $age -lt 15) { $freshProxies += $fp.ProcessName }
        }
    }

    if ($DeepClean -and $freshProxies.Count -gt 0) {
        $skippedDeep = $true
        $why = '代理程序刚重启（{0}），跳过深度项（WinHTTP / TUN / 防火墙 / 结束进程）' -f (($freshProxies | Select-Object -Unique) -join ',')
        Say ("  · " + $why) 'DarkYellow'
        if (-not $DryRun) { Write-Log ("SKIP " + $why) }
    }
    elseif ($DeepClean) {
        # 4. WinHTTP（64 位 + 32 位）
        foreach ($wt in $WinHttpTargets) {
            $info = Get-WinHttpBlobInfo (Get-RegValue $wt.Key 'WinHttpSettings')
            if (-not $info.Direct) {
                if (Test-Admin) {
                    Act "重置 WinHTTP($($wt.Arch)) 代理"
                    if (-not $DryRun) {
                        & $wt.Netsh winhttp reset proxy | Out-Null
                        if ($LASTEXITCODE -ne 0) { [void]$failed.Add("WinHTTP($($wt.Arch)) 重置失败") }
                    }
                } else {
                    [void]$failed.Add("WinHTTP($($wt.Arch)) 重置（需要管理员）")
                }
            }
        }

        # 5. 残留代理进程（15 秒内刚启动的不动、Session 0 服务不动）
        $procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $ProxyProcPattern })
        foreach ($p in $procs) {
            $age = 999
            try { $age = ((Get-Date) - $p.StartTime).TotalSeconds } catch { }
            if ($p.SessionId -eq 0) {
                $skipMsg = "系统服务 {0}({1})，跳过" -f $p.ProcessName, $p.Id
                Say ("  · " + $skipMsg) 'DarkYellow'
                if (-not $DryRun) { Write-Log ("SKIP " + $skipMsg) }
                continue
            }
            if ($age -lt 15) {
                $skipMsg = "刚启动的 {0}({1})，{2:N0} 秒前才起来，跳过" -f $p.ProcessName, $p.Id, $age
                Say ("  · " + $skipMsg) 'DarkYellow'
                if (-not $DryRun) { Write-Log ("SKIP " + $skipMsg) }
                continue
            }
            Act ("结束代理进程 {0}({1})" -f $p.ProcessName, $p.Id)
            if (-not $DryRun) {
                try { $p | Stop-Process -Force -ErrorAction Stop } catch { [void]$failed.Add("结束 $($p.ProcessName) 失败") }
            }
        }

        # 6. 代理工具自己的 TUN 网卡（白名单排除 UU / 迅游 / 深信服 / Tailscale 等）
        $tun = @()
        try {
            $tun = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue |
                     Where-Object { ($_.Status -in @('Up','Disconnected')) -and (Test-TunAdapterMatch $_.Name $_.InterfaceDescription) })
        } catch { $tun = @() }
        foreach ($a in $tun) {
            if (-not (Test-Admin)) { [void]$failed.Add("禁用网卡 $($a.Name)（需要管理员）"); continue }
            Act ("禁用 TUN 网卡 {0} [{1}]" -f $a.Name, $a.InterfaceDescription)
            if (-not $DryRun) {
                try { Disable-NetAdapter -Name $a.Name -Confirm:$false -ErrorAction Stop } catch { [void]$failed.Add("禁用 $($a.Name) 失败") }
            }
        }

        # 7. 代理软件留下的防火墙规则
        $rules = @()
        try {
            $rules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match $FwNamePattern })
        } catch { $rules = @() }
        foreach ($r in $rules) {
            if (-not (Test-Admin)) {
                [void]$failed.Add("删除防火墙规则（共 $($rules.Count) 条，需要管理员）")
                break
            }
            Act ("删除防火墙规则 {0}" -f $r.DisplayName)
            if (-not $DryRun) {
                try { Remove-NetFirewallRule -Name $r.Name -ErrorAction Stop } catch { [void]$failed.Add("删除防火墙规则 $($r.DisplayName) 失败") }
            }
        }
    }

    return [pscustomobject]@{ Actions = $actions; Failed = $failed; SkippedDeep = $skippedDeep }
}

function Test-CleanResult([bool]$DeepCheck = $false, [bool]$SkippedDeep = $false) {
    $s = Get-State
    $bad = @()

    foreach ($c in $s.WinInet) {
        $isHklm = ($c.Key -like 'HKLM*')
        if ($c.Enabled) { $bad += [pscustomobject]@{ Message = "$($c.Hive)系统代理仍开启"; AdminOnly = $isHklm } }
        if ($c.Pac) { $bad += [pscustomobject]@{ Message = "$($c.Hive) PAC 自动配置仍存在"; AdminOnly = $isHklm } }
        if ($c.Server -or $c.Override) { $bad += [pscustomobject]@{ Message = "$($c.Hive)残留代理地址/绕过列表"; AdminOnly = $isHklm } }
        if ($c.BlobDirty -or $c.LegacyBlobDirty) { $bad += [pscustomobject]@{ Message = "$($c.Hive)连接缓存仍有代理记录"; AdminOnly = $isHklm } }
    }

    foreach ($w in @($s.WinHttp | Where-Object { -not $_.Direct })) {
        $bad += [pscustomobject]@{ Message = "WinHTTP($($w.Arch)) 仍有代理"; AdminOnly = $true }
    }

    if (@($s.EnvVars | Where-Object { $_.Scope -eq 'User' }).Count -gt 0) {
        $bad += [pscustomobject]@{ Message = '仍有用户级代理环境变量'; AdminOnly = $false }
    }
    if (@($s.EnvVars | Where-Object { $_.Scope -eq 'Machine' }).Count -gt 0) {
        $bad += [pscustomobject]@{ Message = '仍有机器级代理环境变量'; AdminOnly = $true }
    }

    if ($DeepCheck -and -not $SkippedDeep) {
        $remProcs = @($s.Processes | Where-Object { $_.SessionId -ne 0 } | Where-Object {
            $age = 999
            try { $age = ((Get-Date) - (Get-Process -Id $_.Id -ErrorAction Stop).StartTime).TotalSeconds } catch { }
            $age -ge 15
        })
        if ($remProcs.Count -gt 0) { $bad += [pscustomobject]@{ Message = '仍有残留代理进程'; AdminOnly = $false } }

        $remTun = @($s.TunAdapters | Where-Object { $_.Status -in @('Up','Disconnected') })
        if ($remTun.Count -gt 0) { $bad += [pscustomobject]@{ Message = '仍有启用的 TUN 虚拟网卡'; AdminOnly = $true } }

        if (@($s.FirewallRules).Count -gt 0) { $bad += [pscustomobject]@{ Message = '仍有代理软件防火墙规则'; AdminOnly = $true } }
    }

    $msgs = @($bad | ForEach-Object { $_.Message })
    $adminOnlyRem = ($bad.Count -gt 0) -and (@($bad | Where-Object { -not $_.AdminOnly }).Count -eq 0)
    return [pscustomobject]@{
        State              = $s
        Problems           = $msgs
        AdminOnlyRemaining = $adminOnlyRem
        Ok                 = ($bad.Count -eq 0)
    }
}

function Invoke-ElevatedSelf([string[]]$ForwardArgs) {
    $relay = Join-Path ([IO.Path]::GetTempPath()) ("proxycleanup-relay-{0}.tmp" -f [guid]::NewGuid().ToString('N'))
    $quotedFile = '"' + $PSCommandPath + '"'
    $quotedRelay = '"' + $relay + '"'
    $argParts = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $quotedFile) + $ForwardArgs + @('-Elevated', '-RelayFile', $quotedRelay)
    if ($Quiet -and ($ForwardArgs -notcontains '-Quiet')) { $argParts += '-Quiet' }
    if ($Json -and ($ForwardArgs -notcontains '-Json')) { $argParts += '-Json' }
    $argLine = $argParts -join ' '

    $p = Start-Process -FilePath $PS -ArgumentList $argLine -Verb RunAs -Wait -PassThru
    if (Test-Path $relay) {
        try {
            if ($Json) {
                $raw = Get-Content -Path $relay -Raw -Encoding UTF8
                if ($raw) { Write-Output $raw.TrimEnd() }
            } elseif (-not $Quiet) {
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
            }
        } finally {
            Remove-Item -Path $relay -Force -ErrorAction SilentlyContinue
        }
    }
    exit $p.ExitCode
}

# ---------------------------------------------------------------- 主流程
if ($MyInvocation.InvocationName -ne '.') {
    $isElevatedRun = [bool]$Elevated
    $wantClean     = $Clean -or $Deep
    $wantDeep      = [bool]$Deep
    $wantScan      = $Scan -or (-not $wantClean -and -not $Restore)

    if ($Restore -and ($wantClean -or $Scan)) {
        $errMsg = '参数冲突：-Restore 不能与 -Clean / -Deep / -Scan 同时使用。'
        if ($Json) { Write-JsonOut ([pscustomobject]@{ error = $errMsg }) } else { Say $errMsg 'Red' }
        exit 2
    }

    # 需要管理员时自动提权（-NoElevate 可关）
    if ($wantDeep -and -not $NoElevate -and -not $isElevatedRun -and -not (Test-Admin) -and -not $DryRun) {
        Say '需要管理员权限，正在请求 UAC…' 'Yellow'
        try {
            Invoke-ElevatedSelf @('-Deep')
        } catch {
            Say '提权被取消，只能做不需要管理员的清理。' 'Red'
        }
    }

    if ($Restore -and -not $NoElevate -and -not $isElevatedRun -and -not (Test-Admin)) {
        $latestBakPath = Join-Path $AppDir 'backup-latest.json'
        if (Test-Path $latestBakPath) {
            try {
                $bakObj = Get-Content $latestBakPath -Raw -Encoding UTF8 | ConvertFrom-Json
                if (Test-BackupNeedsAdmin $bakObj) {
                    Say '备份包含管理员项（WinHTTP/TUN/防火墙等），正在请求 UAC…' 'Yellow'
                    Invoke-ElevatedSelf @('-Restore')
                }
            } catch {
                Say '提权被取消，只能还原不需要管理员的项目。' 'Yellow'
            }
        }
    }

    try {
        if ($Restore) {
            $res = Restore-Backup
            if ($Json) { Write-JsonOut ([pscustomobject]@{ restored = $res.Ok; missing = $res.Missing; skipped = $res.Skipped }) }
            if ($res.Missing) { exit 2 }
            if (-not $res.Ok) { exit 1 }
            exit 0
        }

        if ($wantScan) {
            $s = Get-State
            if ($Json) { Write-JsonOut $s } else { Show-State $s }
            exit 0
        }

        # 清理
        $before = Get-State
        Show-State $before

        $bak = $null
        if (-not $DryRun) {
            if (Test-HasProxyTrace $before $wantDeep) {
                $bak = Save-Backup $before -Deep:$wantDeep -IsAdmin:(Test-Admin)
            } else {
                Write-Log 'BACKUP skipped (already clean)'
            }
        }

        Say ''
        Say '---------------- 开始清理 ----------------' 'Cyan'
        if (-not $DryRun) {
            Write-Log ("CLEAN start deep={0} dryrun={1} admin={2}" -f $wantDeep, $DryRun, (Test-Admin))
        }
        $res = Invoke-Cleanup -DeepClean:$wantDeep

        if ($DryRun) {
            if ($Json) {
                Write-JsonOut ([pscustomobject]@{
                    dryRun   = $true
                    actions  = @($res.Actions)
                    failed   = @($res.Failed)
                    problems = @()
                    ok       = $true
                    backup   = $null
                })
            } else {
                if ($res.Failed.Count -gt 0) {
                    Say ('需要管理员（预演未提权）：' + ($res.Failed -join '；')) 'Yellow'
                }
                Say '预演完成（未修改任何设置）。' 'Cyan'
            }
            exit 0
        }

        Say '---------------- 清理后复核 ----------------' 'Cyan'
        $check = Test-CleanResult -DeepCheck:$wantDeep -SkippedDeep:$res.SkippedDeep
        if (-not $check.Ok) {
            # 代理退出的一瞬间可能把 WinHTTP/WinINET 之类又写回去一下，隔 2 秒再看一次，避免误报
            Start-Sleep -Seconds 2
            $check = Test-CleanResult -DeepCheck:$wantDeep -SkippedDeep:$res.SkippedDeep
        }

        if ($Json) {
            Write-JsonOut ([pscustomobject]@{
                actions  = @($res.Actions)
                failed   = @($res.Failed)
                problems = @($check.Problems)
                ok       = $check.Ok
                backup   = $bak
            })
        } else {
            Show-State $check.State
        }

        if ($res.Failed.Count -gt 0) { Say ('未完成：' + ($res.Failed -join '；')) 'Yellow' }
        $adminOnly = (-not (Test-Admin)) -and $check.AdminOnlyRemaining
        if ($check.Ok) {
            Say '结论：代理痕迹已清理干净。' 'Green'
            Write-Log 'CLEAN ok'
        }
        elseif ($adminOnly) {
            Say ('结论：用户级代理已清理；以下管理员项需提权清理（' + ($check.Problems -join '；') + '）。') 'Yellow'
            Write-Log ('CLEAN partial (admin-only): ' + ($check.Problems -join '; '))
        }
        else {
            Say ('结论：还有残留 —— ' + ($check.Problems -join '；')) 'Red'
            Write-Log ('CLEAN residual: ' + ($check.Problems -join '; '))
        }

        if ($bak) { Say ("备份：{0}（用 -Restore 可还原）" -f $bak) 'DarkGray' }

        exit $(if ($check.Ok -or $adminOnly) { 0 } else { 1 })
    }
    catch {
        Write-Log ('ERROR ' + $_.Exception.Message)
        if ($Json) { Write-JsonOut ([pscustomobject]@{ error = $_.Exception.Message }) } else { Say ('出错：' + $_.Exception.Message) 'Red' }
        exit 2
    }
}
