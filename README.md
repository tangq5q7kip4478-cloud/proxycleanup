# ProxyCleanup —— 关掉代理之后，把痕迹收拾干净

代理软件（FlClash / Clash Verge / mihomo / sing-box / v2rayN …）退出时通常只结束自己的进程，
却把「我配过代理」这件事留在系统里。腾讯 ACE、网易 MUA、部分游戏的网络检测都会去读这些设置，
于是你明明已经关掉代理，进游戏还是被判定「使用了代理/加速器」。

这个工具和 `antigravity-proxy-guard` **完全独立**：它不管启动，只管事后打扫。

## 它清理什么

| 位置 | 具体项 | 为什么 ACE 会看到 |
| --- | --- | --- |
| WinINET 系统代理 | `ProxyEnable`、`ProxyServer`、`ProxyOverride`、`AutoConfigURL`（含 HKCU、HKLM 与 32 位 WOW6432Node，以及 `Connections` 二进制缓存） | 最常被读的一项，「Internet 选项 → 连接 → 局域网设置」就是它 |
| WinHTTP 代理 | 64 位与 32 位 `WinHttpSettings`（`netsh winhttp show proxy`） | 与上面**完全独立**的一套设置，很多人只清了 IE 那套 |
| 环境变量 | `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` / `FTP_PROXY` / `SOCKS_PROXY`（不区分大小写，用户级 + 机器级） | 部分反作弊会扫进程环境块 |
| DNS 缓存 | `ipconfig /flushdns`（体检时如发现物理网卡残留 `198.18.*` / `127.0.0.1` 等 TUN DNS 也会提示） | 被代理改写过的解析结果会留在缓存里 |
| 残留进程 | FlClash / FlClashCore / Clash Verge / mihomo / Mihomo Party / Nyanpasu / sing-box / v2ray / xray / NekoBox / Hiddify … | 进程名本身就是特征 |
| TUN 虚拟网卡 | 匹配代理工具 TUN 特征并按白名单排除合法网卡的适配器 | 驱动级特征，`wintun.sys` 这类最显眼 |
| 防火墙规则 | 名称含 `flclash / clash / mihomo / verge / sing-tun / v2ray / xray / nekobox / hiddify / netch` 的规则 | 也会被当成「装过代理工具」的旁证 |

**不会**碰的东西：`hosts` 文件、游戏文件、反作弊驱动、UU / 迅游 / 雷神 / 奇游 / 腾讯加速器 / 深信服 EasyConnect / Tailscale / ZeroTier / Cloudflare WARP / OpenVPN / 纯 WireGuard 等**合法加速器或 VPN** 的网卡（白名单排除）、以及正在运行的代理进程（除非你选深度清理）。

## 用法

双击 `ProxyCleanup.cmd`，用菜单：

```
1  体检                  只看，不改
2  标准清理              关系统代理、删环境变量、刷 DNS（不需要管理员）
3  深度清理              再加 WinHTTP / 残留进程 / TUN / 防火墙规则（会弹 UAC）
4  还原                  把上一次清理前的设置原样放回去（支持 WinINET 缓存、WinHTTP、TUN 与重建防火墙规则）
5  安装自动清理          登录后常驻，代理一退出就自动清
6  卸载自动清理
7  查看自动清理状态
```

命令行也行：

```powershell
powershell -ExecutionPolicy Bypass -File ProxyCleanup.ps1                 # 体检
powershell -ExecutionPolicy Bypass -File ProxyCleanup.ps1 -Clean          # 标准清理
powershell -ExecutionPolicy Bypass -File ProxyCleanup.ps1 -Clean -Deep    # 深度清理
powershell -ExecutionPolicy Bypass -File ProxyCleanup.ps1 -Restore        # 还原
powershell -ExecutionPolicy Bypass -File ProxyCleanup.ps1 -Clean -DryRun  # 只看会做什么
```

体检输出长这样：

```
================ 代理残留体检 ================
系统代理（WinINET，浏览器/大部分程序用的就是这个）：
  [用户] 已开启 → 127.0.0.1:7890
  [本机] 未开启
WinHTTP：直连（干净）
代理环境变量：无
代理端口 7890：没有监听（典型的“设置还在、代理已关”）
代理进程：无
TUN 虚拟网卡：无
代理软件防火墙规则：10 条
==============================================
```

`代理端口没有监听、但系统代理还开着` 就是你说的那种「缓存」：所有程序仍被指向一个死端口，
ACE 一看就知道你配过代理。

### 为什么手工删注册表也清不干净

WinINET 真正生效的状态不只在 `ProxyEnable` 这几个值里，还在：

```
HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections\
    DefaultConnectionSettings   (二进制连接配置)
    SavedLegacySettings         (二进制连接配置)
```

这两个 blob 里第 9 个字节是开关（`0x03` = 走代理、`0x01` = 直连，`0x04` = PAC，`0x08` = 自动检测），后面明文存着
`127.0.0.1:7890` 和整串 `ProxyOverride`。只把 `ProxyEnable` 改成 0，**blob 不会变**——
读 blob 的程序（浏览器、部分反作弊、连接向导）照样认为你在用代理。

所以本工具改完注册表后会调用 `wininet.dll` 的 `InternetSetOption(39/37)` 通知系统刷新，
并直接复核这两个二进制 blob；若仍存在代理标记或明文地址，会直接覆写为干净的直连 blob 并递增计数器，再通知系统刷新一次。

## 自动模式（每次代理关闭后自动清）

两种装法，选一种即可。

**A. 启动项方式（推荐，不需要管理员）**

```powershell
powershell -ExecutionPolicy Bypass -File Install-Watcher.ps1 -Startup -StartNow
```

在「启动」文件夹放一个 `ProxyCleanup.lnk`，登录时静默运行 `ProxyWatcher.ps1 -Loop -Quiet`。
它只清理当前用户能改的部分（WinINET 系统代理、环境变量、DNS 缓存、残留进程），
对 ACE 检测已经够用，且全程不弹 UAC。

**B. 计划任务方式（需要管理员，能多清几项）**

```powershell
powershell -ExecutionPolicy Bypass -File Install-Watcher.ps1 -StartNow
```

注册计划任务 `ProxyCleanup-Watcher`：登录时以最高权限启动，除上面那些，
还能顺带清 64/32 位 WinHTTP 代理、TUN 虚拟网卡、代理软件的防火墙规则。

两者都靠 `ProxyWatcher.ps1` 每 1 秒看一眼非 Session 0 的交互式代理进程，一旦「刚才还在、现在没了」，
等待收尾后再次确认代理没有立刻重启，然后执行一次清理；
脚本内部有单实例互斥锁，两个入口同时被拉起也只会跑一份。

### 和 FlClash 的「关闭按钮」绑定（已在本机验证）

FlClash 的 `minimizeOnExit` 为 `false` 时，点窗口右上角 X 就是**真正退出**（不是最小化到托盘），
所以不需要给它打钩子：进程一走，监视器下一个轮询就发现，流程是

```
点 X（或托盘右键退出）→ 1 秒内检测到进程消失 → 等 2 秒确认未重启 → 清理 → 5 秒后复查
```

两点注意：

- 如果你在 FlClash 设置里把「关闭时最小化」打开，点 X 只是隐藏窗口、进程还在，那就不会触发清理。
- 重开 FlClash 后它自己会把系统代理重新打开（实测 `ProxyEnable=1 / ProxyServer=127.0.0.1:7890`），属于正常现象。

```powershell
powershell -ExecutionPolicy Bypass -File Install-Watcher.ps1 -Status     # 看装了哪种、跑没跑
powershell -ExecutionPolicy Bypass -File Install-Watcher.ps1 -Uninstall  # 全部卸载
```

想换监视的进程或清理参数：

```powershell
.\ProxyWatcher.ps1 -ProcessNames FlClash,FlClashCore -CleanArgs '-Clean -Deep'
```

## 安全设计

- **先备份再动手**：每次确实检测到代理残留再备份，把注册表值（含 Connections 二进制 blob）、环境变量、64/32 位 WinHTTP、已启用 TUN 网卡名、完整防火墙规则属性存到
  `%LOCALAPPDATA%\ProxyCleanup\backups\backup-<时间>.json`（自动保留最近 20 份），`-Restore` 一键还原；系统本来就干净时不会覆盖上一次的备份。
- **只减不加**：不改 `hosts`、不写策略键、不动别的软件。
- **可预演**：`-DryRun` 打印将要执行的每一步，一个字节都不改。
- **日志**：`%LOCALAPPDATA%\ProxyCleanup\cleanup.log`，监视器另有 `watcher.log`（超过 1MB 自动轮转）。

## 边界（说清楚，免得期待错）

- 它清理的是**配置残留**，不是把正在运行的代理藏起来。代理还开着的时候清，只会让系统代理失效，
  进程和网卡依旧在——那种情况请先退出代理，或直接用深度清理结束进程。
- 它不改游戏、不碰 ACE 驱动、不做内核层隐藏。越界去对抗反作弊既不稳定也不合适；
  把「配过代理」的真实痕迹清干净，本来就该是卸载流程的一部分。
- 管理员相关的项（HKLM 系统代理、WinHTTP、机器级环境变量、网卡、防火墙）在非管理员下会被跳过，并在结尾列为「未完成」。
- 深度清理有两条保护：**15 秒内刚启动的交互式代理进程不动**（那是你刚重新打开，不是残留），
  **系统服务进程（session 0，例如 FlClashHelperService / FlClashCore）不杀**（非管理员杀不掉，常驻服务本身也不算「配过代理」的痕迹）。

## 文件

```
proxycleanup/
├─ ProxyCleanup.cmd        # 双击菜单
├─ ProxyCleanup.ps1        # 主程序：体检 / 清理 / 还原
├─ ProxyWatcher.ps1        # 监视代理进程，退出即清理
├─ Install-Watcher.ps1     # 注册/卸载计划任务
├─ Test-ProxyCleanup.ps1   # 只读自检脚本（编码、语法、核心解析/逻辑断言）
└─ README.md
```

所有 `.ps1` 均为 UTF-8 带 BOM，Windows PowerShell 5.1 可直接运行（不需要装 PowerShell 7）。
