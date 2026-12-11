# V5VPN for macOS

A native macOS client for a corporate SSL-VPN gateway that uses **IKEv1 / IPsec**
for its "network connect" (full tunnel) mode. Written from scratch in
**Swift + SwiftUI + Darwin**, with no Python, no Wine, no Windows helper and no
Network Extension entitlement.

> 一个用原生 macOS 技术栈实现的 V5VPN / SecSSL 客户端，覆盖完整接入流程：
> HTTPS 门户登录 → 短信二次认证 → 下发集成配置 → IKEv1 主模式 → Quick Mode /
> ESP → utun 全隧道 → 菜单栏常驻。

---

## 界面预览

| 登录 | 设置 |
|:---:|:---:|
| ![登录](ScreenShots/01-login.png) | ![设置](ScreenShots/02-settings.png) |
| 输入账号和密码；门户地址、端口收在「设置」里 | 首次连接前安装一次特权辅助工具 |

| 短信验证 | 门户首页 |
|:---:|:---:|
| ![短信验证](ScreenShots/03-sms.png) | ![门户首页](ScreenShots/04-home.png) |
| 登录后自动发送验证码，确认后直接建隧道 | 连接成功后的快捷入口，点击用默认浏览器打开 |

使用流程：**登录 → 短信验证 → 自动建立隧道 → 在首页打开内网系统**。
关闭窗口后 App 仍在菜单栏运行；「断开 VPN」只断隧道，「注销登录」才会清除会话。

---

## 目录

- [1. 这个项目是干什么的](#1-这个项目是干什么的)
- [2. 功能特性](#2-功能特性)
- [3. 工作原理](#3-工作原理)
  - [3.1 总览](#31-总览)
  - [3.2 门户认证与短信二次认证](#32-门户认证与短信二次认证)
  - [3.3 集成配置 intergration.xml](#33-集成配置-intergrationxml)
  - [3.4 IKEv1 主模式](#34-ikev1-主模式)
  - [3.5 Quick Mode 与 ESP SA](#35-quick-mode-与-esp-sa)
  - [3.6 私有 ADDRULE 载荷](#36-私有-addrrule-载荷)
  - [3.7 ESP 数据面](#37-esp-数据面)
  - [3.8 utun / 路由 / DNS](#38-utun--路由--dns)
  - [3.9 进程模型：launchd 守护 + 菜单栏](#39-进程模型launchd-守护--菜单栏)
- [4. 目录结构](#4-目录结构)
- [5. 构建](#5-构建)
- [6. 使用](#6-使用)
- [7. 配置文件](#7-配置文件)
- [8. 协议速查表](#8-协议速查表)
- [9. 排障](#9-排障)
- [10. 已知限制](#10-已知限制)
- [11. 安全与隐私](#11-安全与隐私)
- [12. 参考资料](#12-参考资料)
- [13. 许可证](#13-许可证)

---

## 1. 这个项目是干什么的

不少企业 VPN 网关（例如 SecSSL / V5VPN 系列）只提供 Windows 客户端。它们通常
由两套机制组成：

1. **SSL VPN 门户**：网页/客户端通过 HTTPS 登录，做口令 + 短信二次认证，下发
   资源列表（Web、TCP/UDP 资源）和一份集成配置；
2. **网络连接（NC）模式**：客户端再用 **IKEv1 + IPsec ESP** 和网关建立一条
   IPsec 全隧道，把内网网段路由进 `utun`，实现“像本地一样访问内网”。

本项目把这两条链路都用 macOS 原生代码重写：

- 门户登录、短信、Cookie/会话、XML 解析：`URLSession` / 系统 `curl` / WebKit；
- IKEv1 主模式、Quick Mode、私有载荷、ESP 加解密：纯 Swift 实现；
- 虚拟网卡、路由、DNS：`utun` + `ifconfig` / `route` / `networksetup`；
- App：SwiftUI，常驻菜单栏，隧道由 launchd 托管的守护进程运行。

它**不是**把 Windows 客户端套一层 Wine，也不是在 Windows 上做代理转发；Mac 上
的每个报文都是本机原生生成和处理的。

---

## 2. 功能特性

- 口令登录 + 短信二次认证（验证码倒计时、重发、掩码手机号）
- 自动解析 `intergration.xml`：会话、PSK、VIP、路由、策略名、DNS、生命周期
- IKEv1 主模式（PSK + `ID_KEY_ID`），AES-128-CBC / HMAC-SHA1 / MODP1024
- Quick Mode 建立 ESP SA（AES-128-CBC + HMAC-SHA1-96，tunnel mode）
- NAT-T：ESP-in-UDP 与 IKE 共用同一个 UDP socket（默认 1194）
- 私有 `ADDRULE` 载荷，下发/同步内网地址规则
- `utun` 全隧道：自动加内网路由、设置 DNS、退出时完整还原
- 断线自动重连（5 次退避）、每 180 秒刷新门户会话
- 菜单栏常驻：关闭窗口不断线，不占程序坞；连接/断开/退出
- 门户首页快捷入口（从 `intergration.xml` 的 `WEB_RESOURCE` / `TCPUDP_RESOURCE` 提取）
- 设置面板：门户地址/端口收纳在二级界面，带弹出动画
- 登录后自动发短信、验证后自动建隧道；出错才显示日志窗口
- 密码自动保存在本地（0600），不使用钥匙串，启动时无需再次输入电脑密码
- 特权辅助工具：安装一次后连接 VPN 不再需要管理员密码
- 断开与退出不需要管理员密码
- 命令行工具 `v5vpn`：登录、连接、状态、协议自检、ESP 连通性探测

---

## 3. 工作原理

### 3.1 总览

```
┌────────────┐    HTTPS 8899     ┌──────────────────┐
│  V5VPN.app │ ────────────────▶ │  SSL VPN 门户     │
│ / v5vpn    │  口令 + 短信/XML   │  (auth + config)  │
└─────┬──────┘                   └──────────────────┘
      │ 保存 profile.json (0600)
      ▼
┌────────────────────┐   UDP 1194 (IKE + ESP-in-UDP)   ┌──────────────┐
│ 守护进程 (root)     │ ◀────────────────────────────▶ │  VPN 网关     │
│ IKEv1 + ESP + utun │                                 │  (IPsec)     │
└─────┬──────────────┘                                 └──────────────┘
      │ 路由 / DNS
      ▼
   内网 10.0.0.0/8 等
```

关键点：**门户会话只用于换取配置**；IKE 用配置里的 `SESSION id` 作为
`ID_KEY_ID`、用配置里的 PSK 认证，和门户 Cookie 是两套东西。

### 3.2 门户认证与短信二次认证

- 地址：`https://<gateway>:8899`，通常是自签名证书（客户端默认不校验，
  与厂商 Windows 客户端一致；可用 `--strict-tls` 打开严格校验）。
- 登录：`POST /vpn/user/auth/password`
  - body：`username=<b64>&password=<b64>&encode=2&verifycode=`
  - 用户名/口令用 **AES-128-CBC + PKCS#7** 加密后 Base64（key/iv 为厂商客户端
    内置常量，见 `PortalConstants.portalKey/portalIV`）。
  - 返回 `0x00000008` 表示口令通过、需要短信二次认证。
- 短信：
  - `GET /vpn/user/auth/send_smc`：网关向账号绑定的手机号发码（客户端不传手机号）；
  - `POST /vpn/user/auth/smc`，body `smc=<code>`；
  - 成功后服务端 `Set-Cookie: VSG_SESSIONID=...`，后续请求带上它。
- 会话：`VSG_SESSIONID` 同时是 IKE 阶段的 `ID_KEY_ID`（见 3.4）。

### 3.3 集成配置 intergration.xml

登录成功后拉取：

```
GET /vpn/user/portal/intergration.xml?version=2.0
```

解析出的 `Profile` 包含：

| XML 节点 | 含义 | 用途 |
|---|---|---|
| `SESSION/@id` | 会话 ID | IKE `ID_KEY_ID`、门户后续请求 |
| `NC_RESOURCE/IKE/SERVER` | 网关 IP、端口（1194）、ID | IKE 对端 |
| `NC_RESOURCE/IKE/CLIENT` | `id-type="key_id"` | 确认 ID 类型 |
| `NC_RESOURCE/IKE/PSK/@key` | 预共享密钥 | IKE 认证 |
| `PRIVATE-IP/@ip` | 分配给本机的 VIP | 隧道内源地址 |
| `TUNNEL` | 内网网段/策略名 | 路由与 `ADDRULE` |
| `ISAKMP-SA` / `IPSEC-SA` | 生命周期（68400 / 61200 秒） | IKE/ESP 提案 |

> 不同网关版本的标签大小写、单双引号可能不同；解析器同时支持 `XMLParser`
> 和正则回退。

### 3.4 IKEv1 主模式

传输：**UDP 1194**，每个报文前有 4 字节 `00 00 00 00`（non-ESP marker），
与厂商客户端一致。

```
MM1  I -> R   SA(1 个提案) + 7 个 Vendor ID（含 "1234IPV4\0"）      217 字节
MM2  R -> I   选定提案
MM3  I -> R   KE(g^xi) + Nonce + NAT-D + NAT-D                      244 字节
MM4  R -> I   KE(g^xr) + Nonce + NAT-D + NAT-D
MM5  I -> R   ID + HASH（加密）                                      92 字节
MM6  R -> I   ID + HASH + Vendor ID（加密）
```

- 提案：AES-128-CBC / HMAC-SHA1 / MODP1024 / PSK，life-time 68400。
- 认证：`ID_KEY_ID`（IKEv1 ID 类型 **11**），值为 `SESSION id` 原始字节；
  `HASH_I/R = prf(SKEYID, g^xi|xr | CKY-I|R | SAi | IDi)`。
- 密钥：RFC 2409 的 `SKEYID / SKEYID_d / SKEYID_a / SKEYID_e`，AES 密钥取
  `SKEYID_e[:16]`。
- 加密载荷没有额外 IV 字段：MM5 IV = `SHA1(g^xi|g^xr)[:16]`，MM6 IV = MM5
  密文的最后一块；之后的 IV 链按“上一条报文密文最后一块”滚动。

### 3.5 Quick Mode 与 ESP SA

```
QM1  I -> R   HASH(1) + SA + Nonce + IDci + IDcr   （加密，172 字节 IKE）
QM2  R -> I   HASH(2) + SA + Nonce + IDci + IDcr
QM3  I -> R   HASH(3) + ADDRULE
```

关键编码（IKEv1 Phase 2 与 Phase 1 的属性编号完全不同）：

- SA 载荷**必须带** `DOI=1, Situation=1`；
- Proposal #1，协议 ESP(3)，SPI 长度 4；
- Transform ID = **12**（ESP AES-CBC，不是 Phase 1 的 1）；
- 属性编号：`6=KeyLength(128)`、`5=AuthAlg(HMAC-SHA1=2)`、`4=EncapMode`、
  `1=LifeType(seconds)`、`2=LifeDuration(61200)`；
- EncapMode 在检测到 NAT 时为 **3（UDP tunnel）**；
- Nonce 20 字节；`IDci = ID_IPV4_ADDR(VIP)`，`IDcr = ID_IPV4_ADDR_SUBNET(0.0.0.0/0)`；
- 流量选择器：`VIP/32 === 0.0.0.0/0`。

HASH 规则（RFC 2409 §5.5）：

```
HASH(1) = prf(SKEYID_a, M-ID | SA | Ni | IDci | IDcr)
HASH(2) = prf(SKEYID_a, M-ID | Ni | SA | Nr | IDci | IDcr)
HASH(3) = prf(SKEYID_a, 0 | M-ID | Ni | Nr)
```

ESP 密钥：

```
KEYMAT(out) = prf+(SKEYID_d, ESP | SPI_r | Ni | Nr)   // 本机发送
KEYMAT(in)  = prf+(SKEYID_d, ESP | SPI_i | Ni | Nr)   // 本机接收
```

### 3.6 私有 ADDRULE 载荷

网关在 HASH(3) 之后还需要一条私有载荷（IKEv1 payload type **18**），用于把
VIP 与允许访问的内网地址同步给网关：

```
body = VIP(4) | addr_count(4) | (addr(4), mask(4)) * N
              | name_count(4) | (len(1), name) * M
```

它复用 Quick Mode 的 message-id，和 HASH(3) 一起加密发送。即使网关不回包，
ESP 数据面也已经可用；该载荷主要影响细粒度策略。

### 3.7 ESP 数据面

- RFC 2406 **tunnel mode**：`SPI(4) | Seq(4) | IV(16) | Cipher | Pad | PadLen | NextHeader | ICV(12)`。
- 加密 AES-128-CBC，完整性 HMAC-SHA1-96（ICV 覆盖 SPI..Cipher）。
- 序列号单调递增；反重放窗口尚未实现（只校验 HMAC）。
- **NAT-T**：ESP 直接作为 UDP 载荷，发往网关的 **IKE 端口 1194**（不是 4500），
  与 IKE 共用同一个 UDP socket，因此 NAT 映射天然一致。
- 保活：每 20 秒发送 1 字节 `0xff`；网关/客户端都会忽略它。
- 门户会话保活：每 180 秒 `GET /vpn/user/check/session?key=hostId|dateGmt`，
  与 Windows 客户端行为一致，避免服务端回收会话。

### 3.8 utun / 路由 / DNS

- 通过 C shim（`Sources/CUtun`）打开 `com.apple.net.utun_control`，得到 `utunN`；
- `ifconfig utunN <VIP> <VIP> netmask 255.255.255.255 mtu 1280 up`；
- 对 XML 里的每条路由执行 `route add -net <cidr> -interface utunN`；
- `networksetup -setdnsservers` 设置内网 DNS（退出时还原）；
- 读写 utun 的报文是完整 IPv4 包，直接送入 ESP 引擎。

### 3.9 进程模型：launchd 守护 + 菜单栏

```
V5VPN.app (UIElement, 菜单栏)
   │ 首次安装：一次管理员授权
   ▼
com.v5vpn.helper (setuid root，窄接口)
   │ 校验 profile 属主 → launchctl bootstrap system
   ▼
com.v5vpn.tunnel (LaunchDaemon, root)
   ├─ utun / 路由 / DNS
   ├─ IKE + ESP
   └─ /tmp/v5vpn.status.json
```

- 守护进程由 launchd（系统域 LaunchDaemon）托管，**关闭窗口/重启 App 不会断开**；
- 停止：普通用户写 `/tmp/v5vpn.stop`（只接受 `/dev/console` 属主写入），
  守护进程轮询到后清理路由并退出；`v5vpn down` 也是走这条路，所以**不需要 sudo**；
- 断线（网关 DELETE、socket 错误、保活失败）会自动重新握手，最多 5 次；
- 连续失败会提示“会话可能已失效，请重新登录”。

---

## 4. 目录结构

```
V5VPN-macOS/
├── Package.swift
├── build_app.sh                     # 生成 V5VPN.app（含 icns / 签名）
├── Sources/
│   ├── CUtun/                       # utun C shim
│   ├── ICON/                        # 图标源文件（1x/2x/3x PNG）
│   ├── V5VPNCore/
│   │   ├── Crypto/                  # AES-CBC / HMAC-SHA1 / prf+ / DH(MODP1024)
│   │   ├── Portal/                  # 门户 HTTPS、短信、WebKit 登录
│   │   ├── Config/                  # intergration.xml -> Profile
│   │   ├── IKE/Payloads.swift       # IKEv1 载荷编码、ADDRULE
│   │   ├── IKE/IKESession.swift     # 主模式 / Quick Mode / 保活
│   │   ├── ESP/ESPEngine.swift      # ESP 加解密
│   │   ├── Net/                     # UTun / RouteManager
│   │   └── Util/                    # 本地凭据 / 日志 / 状态 / 停止控制
│   ├── v5vpn/main.swift             # 命令行入口
│   └── V5VPNGui/V5VPNApp.swift      # SwiftUI + MenuBarExtra
└── Tests/V5VPNCoreTests/            # AES / DH / 载荷 / XML 单元测试
```

---

## 5. 构建

要求：

- macOS 13+
- Xcode 命令行工具（Swift 5.9+，在 Xcode 26 / Swift 6 上验证）
- 不需要 Apple Developer 账号；本地 ad-hoc 签名即可

```bash
swift build            # 调试构建
swift test             # 12 个单元测试
./build_app.sh         # Release + 生成 V5VPN.app（含 AppIcon.icns）
open V5VPN.app
```

> 首次打开如被 Gatekeeper 拦截：右键 → 打开。应用是本地 ad-hoc 签名，未公证。

---

## 6. 使用

### 6.1 图形界面

1. 打开 `V5VPN.app`：未登录时是一个简洁的账号/密码登录页；
2. 首次使用点左下角 **设置**（带弹出动画）填写门户地址和端口——这两个字段只用于登录，
   不放在主界面；账号/密码会保存在本地并在下次启动时自动回填；
3. 输入账号、密码，点 **登录**：
   - 网关要求二次认证时，客户端**自动发送短信**并弹出验证码窗口；
   - 输入验证码，点 **确认并连接**，会直接建立隧道；首次连接会安装一次
     **特权辅助工具**（需要一次管理员授权），之后连接不再需要输入电脑密码；
4. 连接成功后进入**门户首页**：显示“快捷入口”资源卡片（官网、网络报销等），
   点击即可用默认浏览器打开；右上角可打开设置或注销登录；
5. **断开 VPN** 只断开隧道，保留门户会话——短时间内重新连接不需要短信；
   **注销登录** 会清除会话，下次登录需要重新短信验证；会话过期时客户端会自动
   回到登录页并提示重新登录；
6. 关闭窗口不会断开隧道：App 常驻**菜单栏**（不占程序坞），
   菜单里有“连接/断开/打开主窗口/退出”；退出 App 才会停止隧道；
7. 登录页不显示日志；只有出错时才会弹出带日志详情的错误窗口。

### 6.2 命令行

```bash
# 登录（交互输入密码/短信）
.build/debug/v5vpn login --host <gateway> --port 8899 --user <name>

# 只验证口令、不发短信
.build/debug/v5vpn auth-check --host <gateway> --user <name> --password '***'

# 建立隧道（前台；需要 root）
sudo .build/debug/v5vpn up

# 后台守护（GUI 用的就是它）
sudo .build/debug/v5vpn up --daemon

# 状态 / 停止
.build/debug/v5vpn status
.build/debug/v5vpn down

# 不需要 root 的 IKE / ESP 自检
.build/debug/v5vpn ike-test
.build/debug/v5vpn esp-ping 10.0.0.10

# 解析 / 导入一份 XML
.build/debug/v5vpn inspect /path/to/intergration.xml
.build/debug/v5vpn import  /path/to/intergration.xml --profile /tmp/p.json

# 加密/编码自检
.build/debug/v5vpn self-test
```

日志：`/tmp/v5vpn.log`；状态：`/tmp/v5vpn.status.json`。
用 `sudo` 运行时程序会通过 `SUDO_USER` 找到该用户的 profile，而不是 `/var/root`。

---

## 7. 配置文件

`~/Library/Application Support/V5VPN/profile.json`（权限 0600）：

| 字段 | 说明 |
|---|---|
| `portalHost` / `portalPort` | 门户地址（HTTPS） |
| `username` | 账号 |
| `sessionID` | `SESSION/@id`，IKE `ID_KEY_ID` |
| `ikeHost` / `ikePort` | IKE 网关（通常 1194） |
| `serverID` | 网关 IPsec ID |
| `clientID` | 客户端 ID（key_id） |
| `psk` | 预共享密钥（**敏感**） |
| `vip` / `vipMask` | 分配给本机的虚拟 IP |
| `routes` | 内网路由列表 |
| `dns` | 内网 DNS |
| `addrRuleAddrs` / `addrRuleNames` | `ADDRULE` 地址与策略名 |
| `ikeLifetime` / `espLifetime` | SA 生命周期（秒） |
| `tunnelNames` | 资源/隧道名称 |
| `xmlSHA256` | 原始 XML 摘要（便于排查配置变化） |

密码保存在 **`credentials.json`（0600，与 `profile.json` 同目录）**，不使用系统钥匙串，
因此启动时不会弹出要求输入电脑密码的授权框，也不需要在每次连接时输入密码。

---

## 8. 协议速查表

| 项目 | 值 |
|---|---|
| 门户 | HTTPS `:8899`，自签名证书 |
| 登录 body | `username/password`（AES-128-CBC+Base64）`&encode=2&verifycode=` |
| 短信 | `GET send_smc` → `POST smc`（`smc=<code>`） |
| 配置 | `GET /vpn/user/portal/intergration.xml?version=2.0` |
| IKE | v1 主模式，UDP 1194，4 字节 non-ESP marker |
| IKE 提案 | AES-128-CBC / HMAC-SHA1 / MODP1024 / PSK |
| IKE ID | `ID_KEY_ID`（类型 **11**）= `SESSION id` |
| 线上长度 | MM1 217 / MM3 244 / MM5 92（不含 4 字节前缀） |
| Quick Mode | SA 带 DOI/Situation，Proposal #1，ESP Transform ID **12** |
| QM 属性 | `6=KeyLen 5=AuthAlg 4=Encap 1=LifeType 2=LifeDur` |
| QM 选择器 | `VIP/32 === 0.0.0.0/0` |
| QM 长度 | 176（含 4 字节前缀） |
| ESP | AES-128-CBC + HMAC-SHA1-96，tunnel mode |
| NAT-T | ESP-in-UDP 到 1194，与 IKE 同 socket |
| 保活 | 1 字节 `0xff` / 20 秒；门户 check 每 180 秒 |
| 私有载荷 | IKEv1 type 18 `ADDRULE` |

---

## 9. 排障

IKE 通知码（RFC 2408）与常见原因：

| Notify | 名称 | 本项目里通常意味着 |
|---|---|---|
| 14 | NO_PROPOSAL_CHOSEN | 提案算法不被接受 |
| 15 | BAD_PROPOSAL_SYNTAX | Quick Mode 属性编号/Transform ID 用错（Phase 2 与 Phase 1 不同） |
| 16 | PAYLOAD_MALFORMED | QM SA 缺 DOI/Situation，或载荷长度不对 |
| 17 | INVALID_KEY_INFORMATION | PFS/DH 组不匹配 |
| 18 | INVALID_ID_INFORMATION | IKE ID 类型不是 `ID_KEY_ID(11)`，或 QM 选择器不匹配 |
| 23 | INVALID_HASH_INFORMATION | QM HASH/密钥派生错误 |
| 24 | AUTHENTICATION_FAILED | PSK 错误或会话失效 |

其他常见问题：

- `登录超时`：门户对认证接口有限速；等待几分钟或换网络。
- `连接失败 / 连续失败`：门户会话过期，重新登录即可。
- `utun 创建失败`：没有用 root 运行，或系统策略限制。
- `能连上但访问不了内网`：检查路由是否添加、DNS 是否设置、
  目标地址是否在 `TUNNEL`/`SECURED-ROUTE` 列表中。
- 想确认 ESP 是否真的通：`v5vpn esp-ping <内网 IP>`（不需要 root，
  会自己完成一次 IKE + QM，然后发一个内网 ICMP）。

---

## 10. 已知限制

- 只实现 IPv4；IPv6 内网、非 CIDR 的地址范围暂不支持。
- 不支持国密（`SM1-MAGIC=1` 会直接报错）。
- 只做 IPsec 全隧道；未实现厂商的 Web/TCP 资源代理（NC/WFP 应用级代理）。
- 未实现 IKE/CHILD_SA rekey（生命周期约 17–19 小时）；断线会自动重连。
- 未实现 ESP 反重放窗口（只校验 HMAC）。
- 首次使用需要在「设置」里安装一次特权辅助工具（`/Library/PrivilegedHelperTools/`，
  setuid root 的窄接口启动器）；之后连接不需要管理员密码。守护进程由
  launchd 的系统域 LaunchDaemon 托管，重启电脑后不会自启。
- 不同网关版本的协议细节可能存在差异。

---

## 11. 安全与隐私

- 仓库**不包含**密码、PSK、会话 ID、真实网关地址或内网地址；示例均使用
  `vpn.example.com` / `10.0.0.0/8` 等占位值。
- 密码以明文保存在本机 `credentials.json`（0600），不使用钥匙串；
  `profile.json` 含 PSK/VIP，权限同为 0600，不要提交或外发。
- 门户默认不校验证书（与厂商客户端一致），存在中间人风险；
  对安全要求高时使用 `--strict-tls` 并配置可信 CA。
- 日志会包含 VIP、网关、协商细节；对外分享前请先脱敏。
- 本项目仅用于**你本人有权使用的账号与网络**，目的是在 macOS 上正常接入，
  不是绕过访问控制。请遵守所在组织的安全策略与当地法律。

---

## 12. 参考资料

- RFC 2407（IPsec DOI）
- RFC 2408（ISAKMP）
- RFC 2409（IKEv1）
- RFC 2406（ESP）
- RFC 3947 / RFC 3948（NAT-T）

## 13. 许可证

本项目采用 **Apache License 2.0**，详见仓库根目录的 [`LICENSE`](LICENSE)。
