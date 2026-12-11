import Foundation
import Darwin
import AppKit
import V5VPNCore

struct Options {
    var host = PortalConstants.defaultHost
    var port = PortalConstants.defaultPort
    var user = PortalConstants.defaultUsername
    var password: String?
    var smsCode: String?
    var timeout: TimeInterval = 60
    var strictTLS = false
    var verbose = false
    var profilePath: String?
    var xmlPath: String?
    var positionals: [String] = []
    var webMode = "client"
    var daemon = false
    var daemonChild = false
}

func usage() {
    print("""
    V5VPN macOS 客户端

    用法:
      v5vpn login [选项]        登录门户（含短信二次认证），保存隧道配置
      sudo v5vpn up [选项]      建立 IKE/IPsec 隧道并接管内网路由/DNS
      v5vpn down                停止正在运行的隧道
      v5vpn status              查看隧道状态
      v5vpn inspect <xml>       解析并打印 intergration.xml
      v5vpn self-test           运行加密/编码自检

    选项:
      --host <ip>        门户地址（留空则用 profile 中的地址）
      --port <port>      门户端口（默认 \(PortalConstants.defaultPort)）
      --user <name>      用户名（留空则用 profile 中的账号）
      --password <pwd>   密码（不推荐；默认从本地凭据/交互读取）
      --sms-code <code>  短信验证码（非交互模式）
      --timeout <sec>    门户请求超时（默认 60）
      --strict-tls       严格校验门户证书（默认接受自签名证书）
      --profile <path>   配置文件路径
      --verbose          详细日志
    """)
}

func parseOptions(_ args: [String]) -> Options {
    var o = Options()
    var i = 0
    while i < args.count {
        let a = args[i]
        func next() -> String? {
            if i + 1 < args.count { i += 1; return args[i] }
            return nil
        }
        switch a {
        case "--host": o.host = next() ?? o.host
        case "--port": o.port = Int(next() ?? "") ?? o.port
        case "--user": o.user = next() ?? o.user
        case "--password": o.password = next()
        case "--sms-code": o.smsCode = next()
        case "--timeout": o.timeout = TimeInterval(next() ?? "") ?? o.timeout
        case "--strict-tls": o.strictTLS = true
        case "--profile": o.profilePath = next()
        case "--mode": o.webMode = next() ?? o.webMode
        case "--verbose", "-v": o.verbose = true
        case "--daemon": o.daemon = true
        case "--daemon-child": o.daemon = true; o.daemonChild = true
        default:
            if a.hasPrefix("--host=") { o.host = String(a.dropFirst(7)) }
            else if a.hasPrefix("--port=") { o.port = Int(a.dropFirst(7)) ?? o.port }
            else if a.hasPrefix("--user=") { o.user = String(a.dropFirst(7)) }
            else if a.hasPrefix("--profile=") { o.profilePath = String(a.dropFirst(10)) }
            else if !a.hasPrefix("-") { o.positionals.append(a) }
        }
        i += 1
    }
    return o
}

func askPassword() -> String? {
    guard let c = getpass("密码: ") else { return nil }
    let s = String(cString: c)
    return s.isEmpty ? nil : s
}

func askSMS(_ ch: SMSChallenge) throws -> String {
    print("")
    print("短信验证码已发送至 \(ch.maskedPhone.isEmpty ? "绑定的手机" : ch.maskedPhone)（\(ch.timeout) 秒内有效）")
    print("请输入短信验证码: ", terminator: "")
    guard let line = readLine()?.trimmingCharacters(in: .whitespacesAndNewlines), !line.isEmpty else {
        throw PortalError.message("未输入验证码")
    }
    return line
}

// MARK: - login

/// 命令行未显式给出网关/账号时，从已保存的 profile 里取（避免写死任何真实地址）。
func resolvePortalOptions(_ o: Options) -> Options {
    var r = o
    let url = o.profilePath.map { URL(fileURLWithPath: $0) } ?? ProfileStore.defaultProfileURL
    if r.host.isEmpty || r.user.isEmpty || r.port == PortalConstants.defaultPort {
        if let p = try? ProfileStore.load(from: url) {
            if r.host.isEmpty { r.host = p.portalHost }
            if r.user.isEmpty { r.user = p.username }
            if r.port == PortalConstants.defaultPort { r.port = p.portalPort }
        }
    }
    return r
}

func requirePortal(_ o: Options) -> Bool {
    if o.host.isEmpty {
        print("错误: 未指定网关。请用 --host <gateway>，或先完成一次登录生成 profile。")
        return false
    }
    if o.user.isEmpty {
        print("错误: 未指定用户名。请用 --user <name>，或先完成一次登录生成 profile。")
        return false
    }
    return true
}

func commandLogin(_ options: Options) -> Int32 {
    let o = resolvePortalOptions(options)
    guard requirePortal(o) else { return 2 }
    do {
        var password = o.password
        if password == nil {
            password = CredentialStore.password(user: o.user, host: o.host, port: o.port)
        }
        if password == nil {
            password = askPassword()
        }
        guard let pwd = password, !pwd.isEmpty else {
            print("错误: 未提供密码")
            return 2
        }

        let client = PortalClient(host: o.host, port: o.port, timeout: o.timeout,
                                  strictTLS: o.strictTLS, verbose: o.verbose)
        if !o.strictTLS {
            print("提示: 默认接受网关自签名证书（可在 verbose 日志中核对证书指纹）")
        }
        _ = try? client.getVersion()
        _ = try? client.getGlobalConfig()
        let r = try client.loginPassword(username: o.user, password: pwd)
        if r.code == PortalConstants.codeNeedSMS {
            if let sms = o.smsCode {
                let ch = try client.sendSMS()
                print("验证码已发送至 \(ch.maskedPhone.isEmpty ? "账号绑定手机" : ch.maskedPhone)")
                try client.verifySMS(sms)
            } else {
                print("")
                print("口令已通过。网关要求短信二次认证。")
                print("手机号由账号在网关侧绑定，本软件不需要也不能指定手机号；")
                print("验证码由网关调用短信平台发送，响应只返回掩码号码。")
                print("")
                print("按回车发送验证码到账号绑定手机（Ctrl-C 取消）: ", terminator: "")
                _ = readLine()
                let ch = try client.sendSMS()
                print("已发送至 \(ch.maskedPhone.isEmpty ? "账号绑定手机" : ch.maskedPhone)，有效期 \(ch.timeout) 秒")
                print("请输入短信验证码: ", terminator: "")
                guard let code = readLine()?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !code.isEmpty else {
                    throw PortalError.message("未输入验证码")
                }
                try client.verifySMS(code)
            }
        } else if !r.isOK {
            if r.code == PortalConstants.codeNeedVerifyCode {
                throw PortalError.result(code: r.code,
                                         message: "服务端要求图形验证码，暂不支持；请先在浏览器完成一次登录")
            }
            throw PortalError.result(code: r.code,
                                     message: r.message.isEmpty ? "口令认证失败" : r.message)
        }
        let xml = try client.fetchIntegration()
        let profile = try IntegrationXML.parse(data: xml, portalHost: o.host,
                                               portalPort: o.port, username: o.user)
        let path = o.profilePath ?? ProfileStore.defaultProfileURL.path
        try ProfileStore.save(profile, to: URL(fileURLWithPath: path))
        _ = CredentialStore.save(username: o.user, host: o.host, port: o.port, password: pwd)

        print("")
        print("登录成功，配置已保存: \(path)")
        print("  会话 ID : \(profile.sessionID)")
        print("  内网网关: \(profile.serverID):\(profile.ikePort)  (公网入口 \(profile.ikeHost))")
        print("  虚拟 IP : \(profile.vip)/32")
        print("  PSK     : \(profile.psk.count) 字符")
        print("  路由    : \(profile.routes.count) 条")
        print("  ADDRULE : \(profile.addrRuleAddrs.count) 个地址 / \(profile.addrRuleNames.count) 个名称")
        print("  DNS     : \(profile.dns.joined(separator: ", "))")
        print("")
        print("下一步: sudo v5vpn up")
        return 0
    } catch {
        print("登录失败: \(error)")
        return 1
    }
}

// MARK: - probe / auth-check

func commandProbe(_ options: Options) -> Int32 {
    let o = resolvePortalOptions(options)
    guard requirePortal(o) else { return 2 }
    do {
        let client = PortalClient(host: o.host, port: o.port, timeout: o.timeout,
                                  strictTLS: o.strictTLS, verbose: o.verbose)
        let v = try client.probe()
        print("门户可达: \(o.host):\(o.port)")
        print("version.xml: \(v.isEmpty ? "(empty)" : v)")
        let g = try client.getGlobalConfig()
        print("globalconfig: \(g.count) 个字段")
        return 0
    } catch {
        print("探测失败: \(error)")
        return 1
    }
}

func commandAuthCheck(_ options: Options) -> Int32 {
    let o = resolvePortalOptions(options)
    guard requirePortal(o) else { return 2 }
    do {
        var password = o.password ?? CredentialStore.password(user: o.user, host: o.host, port: o.port)
        if password == nil { password = askPassword() }
        guard let pwd = password else { print("错误: 未提供密码"); return 2 }
        let client = PortalClient(host: o.host, port: o.port, timeout: o.timeout,
                                  strictTLS: o.strictTLS, verbose: o.verbose)
        let r = try client.loginPassword(username: o.user, password: pwd)
        print(String(format: "认证返回: code=0x%x msg=%@", r.code & 0xFFFF_FFFF, r.message))
        if r.code == PortalConstants.codeNeedSMS {
            print("口令正确，服务端要求短信二次认证（本命令不会发送短信）")
        } else if r.isOK {
            print("口令认证成功，且无需短信二次认证")
        }
        return r.isOK || r.code == PortalConstants.codeNeedSMS ? 0 : 1
    } catch {
        print("认证检查失败: \(error)")
        return 1
    }
}

// MARK: - import / ike-test

func commandImport(_ path: String, _ o: Options) -> Int32 {
    do {
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        let p = try IntegrationXML.parse(data: data, portalHost: o.host,
                                         portalPort: o.port, username: o.user)
        let out = o.profilePath ?? ProfileStore.defaultProfileURL.path
        try ProfileStore.save(p, to: URL(fileURLWithPath: out))
        print("已导入 \(path) -> \(out)")
        print("  SESSION : \(p.sessionID)")
        print("  SERVER  : \(p.serverID):\(p.ikePort)")
        print("  VIP     : \(p.vip)")
        print("  PSK     : \(p.psk)")
        print("  Routes  : \(p.routes.count) 条")
        print("  ADDRULE : \(p.addrRuleAddrs.count) 个地址 / \(p.addrRuleNames.count) 个名称")
        return 0
    } catch {
        print("导入失败: \(error)")
        return 1
    }
}

func commandIKETest(_ o: Options) -> Int32 {
    do {
        Log.verbose = o.verbose
        let url = o.profilePath.map { URL(fileURLWithPath: $0) } ?? ProfileStore.defaultProfileURL
        let p = try ProfileStore.load(from: url)
        print("IKE 测试: \(p.ikeEndpoint), VIP \(p.vip), ID \(p.clientID)")
        let session = try IKESession(profile: p, verbose: true) { line in
            print("[ike] \(line)")
        }
        try session.handshake()
        print("IKE/ESP 握手成功")
        try? session.sendKeepalive()
        return 0
    } catch {
        print("IKE 测试失败: \(error)")
        return 1
    }
}

// MARK: - WebKit auth check

func commandWebAuthCheck(_ options: Options) -> Int32 {
    let o = resolvePortalOptions(options)
    guard requirePortal(o) else { return 2 }
    var password = o.password ?? CredentialStore.password(user: o.user, host: o.host, port: o.port)
    if password == nil { password = askPassword() }
    guard let pwd = password, !pwd.isEmpty else {
        print("错误: 未提供密码")
        return 2
    }
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    var done = false
    var rc: Int32 = 1
    let web = WebPortalLogin(host: o.host, port: o.port, strictTLS: o.strictTLS)
    let mode: WebPortalLogin.LoginMode = o.webMode == "browser" ? .browser : .client
    web.start { result in
        switch result {
        case .failure(let e):
            print("门户页面加载失败: \(e)")
            done = true
        case .success:
            web.loginPassword(username: o.user, password: pwd, mode: mode) { r in
                switch r {
                case .success(let pr):
                    print(String(format: "WebKit 认证返回: code=0x%x msg=%@",
                                 pr.code & 0xFFFF_FFFF, pr.message))
                    if pr.code == PortalConstants.codeNeedSMS {
                        print("口令通过，需要短信二次认证（本命令不会发送短信）")
                    }
                    rc = (pr.isOK || pr.code == PortalConstants.codeNeedSMS) ? 0 : 1
                case .failure(let e):
                    print("WebKit 认证失败: \(e)")
                }
                done = true
            }
        }
    }
    let deadline = Date().addingTimeInterval(40)
    while !done && Date() < deadline {
        RunLoop.current.run(until: Date().addingTimeInterval(0.1))
    }
    if !done {
        print("WebKit 登录超时")
        rc = 1
    }
    web.close()
    return rc
}

// MARK: - privileged helper

let helperDirPath = "/Library/PrivilegedHelperTools"
let installedCLIPath = helperDirPath + "/v5vpn"
let installedHelperPath = helperDirPath + "/com.v5vpn.helper"

func copyExecutable(_ src: String, to dst: String, mode: Int) throws {
    let fm = FileManager.default
    try fm.createDirectory(atPath: helperDirPath, withIntermediateDirectories: true)
    if fm.fileExists(atPath: dst) { try fm.removeItem(atPath: dst) }
    try fm.copyItem(atPath: src, toPath: dst)
    // 先改属主：chown 会清掉 setuid/setgid 位，所以 chmod 必须放在最后单独做。
    try fm.setAttributes([
        .ownerAccountID: 0,
        .groupOwnerAccountID: 0,
    ], ofItemAtPath: dst)
    guard chmod(dst, mode_t(mode)) == 0 else {
        throw NSError(domain: "V5VPN", code: Int(errno),
                      userInfo: [NSLocalizedDescriptionKey: "chmod 失败: \(String(cString: strerror(errno)))"])
    }
}

func commandInstallHelper() -> Int32 {
    guard UserEnv.isRoot else {
        print("错误: 安装辅助工具需要 root 权限")
        return 2
    }
    let cli = currentExecutablePath()
    let helperSrc = URL(fileURLWithPath: cli)
        .deletingLastPathComponent().appendingPathComponent("v5vpn-helper").path
    guard FileManager.default.isExecutableFile(atPath: helperSrc) else {
        print("错误: 找不到 v5vpn-helper（\(helperSrc)）")
        return 1
    }
    do {
        try copyExecutable(cli, to: installedCLIPath, mode: 0o755)
        try copyExecutable(helperSrc, to: installedHelperPath, mode: 0o4755)
        let attrs = try FileManager.default.attributesOfItem(atPath: installedHelperPath)
        let mode = (attrs[.posixPermissions] as? Int) ?? 0
        let owner = (attrs[.ownerAccountID] as? Int) ?? -1
        guard owner == 0, (mode & 0o4000) != 0 else {
            print("安装失败: helper 的 setuid 未生效 (mode=\(String(mode, radix: 8)), uid=\(owner))")
            return 1
        }
        print("辅助工具已安装，之后连接不再需要管理员密码")
        return 0
    } catch {
        print("安装失败: \(error)")
        return 1
    }
}

func commandUninstallHelper() -> Int32 {
    guard UserEnv.isRoot else {
        print("错误: 卸载辅助工具需要 root 权限")
        return 2
    }
    try? FileManager.default.removeItem(atPath: installedHelperPath)
    try? FileManager.default.removeItem(atPath: installedCLIPath)
    TunnelControl.requestStop()
    print("辅助工具已卸载")
    return 0
}

// MARK: - up

/// 通过 launchd 提交守护进程（独立 coalition，App 退出/崩溃也不会被连带杀死）。
/// 失败时回退到 posix_spawn + setsid。
func currentExecutablePath() -> String {
    if let p = Bundle.main.executablePath, !p.isEmpty { return p }
    return URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL.path
}

func launchctl(_ args: [String]) -> Int32 {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
    p.arguments = args
    p.standardOutput = Pipe()
    p.standardError = Pipe()
    do {
        try p.run()
        p.waitUntilExit()
        return p.terminationStatus
    } catch {
        return -1
    }
}

func xmlEscape(_ s: String) -> String {
    s.replacingOccurrences(of: "&", with: "&amp;")
        .replacingOccurrences(of: "<", with: "&lt;")
        .replacingOccurrences(of: ">", with: "&gt;")
}

/// 用显式的 system 域 LaunchDaemon 启动守护进程。
/// 不能用 `launchctl submit`：从用户会话里调用时它会落到用户域，守护进程以普通用户
/// 身份运行，随后被 root 检查拒绝（exit 2）。
func submitDaemon(profilePath: String, verbose: Bool) throws -> Bool {
    let exe = currentExecutablePath()
    let label = "com.v5vpn.tunnel"
    let plistPath = "/Library/LaunchDaemons/\(label).plist"

    var progArgs = [exe, "up", "--daemon-child", "--profile", profilePath]
    if verbose { progArgs.append("--verbose") }
    let argsXML = progArgs.map { "<string>\(xmlEscape($0))</string>" }.joined(separator: "\n        ")
    let plist = """
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
    <plist version="1.0">
    <dict>
        <key>Label</key><string>\(label)</string>
        <key>ProgramArguments</key>
        <array>
            \(argsXML)
        </array>
        <key>RunAtLoad</key><false/>
        <key>KeepAlive</key><false/>
        <key>ThrottleInterval</key><integer>1</integer>
        <key>StandardOutPath</key><string>/dev/null</string>
        <key>StandardErrorPath</key><string>/dev/null</string>
    </dict>
    </plist>
    """
    try plist.write(toFile: plistPath, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o644,
                                           .ownerAccountID: 0,
                                           .groupOwnerAccountID: 0],
                                          ofItemAtPath: plistPath)

    // 先卸载旧 job（忽略不存在），再显式 bootstrap 到 system 域并启动。
    _ = launchctl(["bootout", "system/\(label)"])
    let boot = launchctl(["bootstrap", "system", plistPath])
    let kick = launchctl(["kickstart", "system/\(label)"])
    Log.line("launchd: bootstrap=\(boot) kickstart=\(kick) plist=\(plistPath)")
    return boot == 0 || kick == 0
}

func spawnDaemon(profilePath: String, verbose: Bool) throws {
    let exe = currentExecutablePath()
    var args = [exe, "up", "--daemon-child", "--profile", profilePath]
    if verbose { args.append("--verbose") }
    var cArgs: [UnsafeMutablePointer<CChar>?] = args.map { strdup($0) }
    cArgs.append(nil)
    defer { for p in cArgs { if let p { free(p) } } }

    var pid = pid_t()
    let rc = cArgs.withUnsafeBufferPointer { buf in
        posix_spawn(&pid, exe, nil, nil, buf.baseAddress, environ)
    }
    guard rc == 0 else {
        throw IKEError.socket("posix_spawn 失败: \(String(cString: strerror(rc)))")
    }
}

/// 由父进程 posix_spawn 出来的守护进程入口：脱离会话/进程组并接管标准输入输出。
func detachDaemon() {
    _ = setsid()
    _ = chdir("/")

    // 日志由 Log.line 自己写文件；stdio 到 /dev/null，避免重复行。
    let nullFD = open("/dev/null", O_RDWR)
    if nullFD >= 0 { dup2(nullFD, 0); dup2(nullFD, 1); dup2(nullFD, 2); close(nullFD) }
}

final class TunnelRunner {
    let profile: Profile
    let verbose: Bool
    var running = true
    var tun: UTun?
    var routes: RouteManager?
    var session: IKESession?
    private var signalSources: [DispatchSourceSignal] = []
    private var portalCheckInFlight = false
    private var sessionDead = false

    init(profile: Profile, verbose: Bool) {
        self.profile = profile
        self.verbose = verbose
    }

    func run() throws {
        Log.verbose = verbose
        Log.line("启动 V5VPN: \(profile.username) -> \(profile.ikeEndpoint), VIP \(profile.vip)")
        TunnelControl.clearStop()

        let tun = try UTun()
        self.tun = tun
        Log.line("已创建 \(tun.name)")

        let rm = RouteManager(tunName: tun.name, ikeHost: profile.ikeHost,
                              dnsServers: profile.dns) { Log.line($0) }
        self.routes = rm
        try rm.configureInterface(vip: profile.vip, mtu: 1280)
        rm.installRoutes(profile.routes)
        rm.setupDNS()

        installSignalHandlers()

        var failures = 0
        while running {
            if TunnelControl.stopRequested() {
                Log.line("收到停止请求")
                break
            }
            do {
                let s = try IKESession(profile: profile, verbose: verbose) { Log.line($0) }
                self.session = s
                Log.line("正在建立 IKE/ESP 隧道…")
                try s.handshake()
                failures = 0
                writeStatus(state: "connected", message: "IKE/ESP 已建立")
                Log.line("隧道运行中（断线会自动重连）")

                sessionDead = false
                let reason = packetLoop()
                if !running || TunnelControl.stopRequested() { break }
                Log.line("隧道中断：\(reason)")
                writeStatus(state: "connecting", message: "断线重连中")
            } catch {
                failures += 1
                Log.line("连接失败（第 \(failures) 次）: \(error)")
                if failures >= 5 {
                    Log.line("连续失败，停止重试；门户会话可能已失效，请重新登录")
                    break
                }
                writeStatus(state: "connecting", message: "重连中")
                let delay = min(30, 3 * failures)
                Log.line("\(delay) 秒后重试…")
                pause(Double(delay))
            }

            guard running else { break }
            pause(3)
        }

        shutdown()
    }

    /// 可被停止文件/信号打断的 sleep，避免重连退避期间无法断开。
    private func pause(_ seconds: Double) {
        let deadline = Date().addingTimeInterval(seconds)
        while running && Date() < deadline {
            if TunnelControl.stopRequested() {
                running = false
                return
            }
            usleep(250_000)
        }
    }

    private func writeStatus(state: String, message: String) {
        let status = VPNStatus(pid: getpid(), state: state,
                               startedAt: Int(Date().timeIntervalSince1970),
                               vip: profile.vip, server: profile.ikeEndpoint,
                               routes: profile.routes.count, message: message)
        status.write()
    }

    private func installSignalHandlers() {
        // SIGHUP 直接忽略：脱离终端后不应因此退出。
        signal(SIGHUP, SIG_IGN)
        for sig in [SIGINT, SIGTERM] {
            signal(sig, SIG_IGN)
            let src = DispatchSource.makeSignalSource(signal: sig, queue: .global())
            src.setEventHandler { [weak self] in
                Log.line("收到信号 \(sig)，正在停止")
                self?.running = false
            }
            src.resume()
            signalSources.append(src)
        }
    }

    /// 返回中断原因；正常停止时 running 已为 false。
    private func packetLoop() -> String {
        guard let tun, let session else { return "会话不存在" }
        var lastKeepalive = Date()
        var lastPortalCheck = Date()
        Log.line("开始转发（每 20s 保活 / 每 180s 刷新门户会话）")

        while running {
            if sessionDead { return "网关已删除 IKE/ESP SA" }
            if TunnelControl.stopRequested() {
                Log.line("收到停止请求")
                running = false
                return "停止"
            }

            var fds = [
                pollfd(fd: tun.fd, events: Int16(POLLIN), revents: 0),
                pollfd(fd: session.transport.fd, events: Int16(POLLIN), revents: 0),
            ]
            let n = poll(&fds, 2, 500)
            if n < 0 {
                if errno == EINTR { continue }
                return "poll 失败: \(String(cString: strerror(errno)))"
            }

            if n > 0 && (fds[1].revents & Int16(POLLIN)) != 0 {
                drainUDP(session: session)
            }
            if n > 0 && (fds[0].revents & Int16(POLLIN)) != 0 {
                if let packet = tun.readPacket(), !packet.isEmpty,
                   (packet[packet.startIndex] >> 4) == 4 {
                    do {
                        try session.sendESP(packet)
                    } catch {
                        return "ESP 发送失败: \(error)"
                    }
                }
            }

            if Date().timeIntervalSince(lastKeepalive) >= 20 {
                do {
                    try session.sendKeepalive()
                } catch {
                    return "保活发送失败: \(error)"
                }
                lastKeepalive = Date()
            }

            if Date().timeIntervalSince(lastPortalCheck) >= 180 {
                lastPortalCheck = Date()
                portalKeepAlive()
            }
        }
        return "停止"
    }

    /// 与 Windows 客户端一致：定期刷新门户会话（check/session），避免服务端回收。
    private func portalKeepAlive() {
        guard !portalCheckInFlight else { return }
        portalCheckInFlight = true
        let host = profile.portalHost
        let port = profile.portalPort
        let sid = profile.sessionID
        DispatchQueue.global().async { [weak self] in
            defer { self?.portalCheckInFlight = false }
            for key in ["hostId", "dateGmt"] {
                let url = "https://\(host):\(port)/vpn/user/check/session?key=\(key)"
                let p = Process()
                p.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
                p.arguments = ["-k", "-sS", "--noproxy", "*", "--max-time", "10",
                               "-H", "Cookie: VSG_SESSIONID=\(sid)", url]
                let pipe = Pipe()
                p.standardOutput = pipe
                p.standardError = Pipe()
                do {
                    try p.run()
                    p.waitUntilExit()
                    let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(),
                                     encoding: .utf8) ?? ""
                    if p.terminationStatus != 0 || !out.contains("0x00000000") {
                        Log.line("门户会话刷新失败(\(key)): \(out.isEmpty ? "无响应" : out.prefix(120))")
                    } else {
                        Log.debug("门户会话已刷新(\(key))")
                    }
                } catch {
                    Log.line("门户会话刷新失败(\(key)): \(error)")
                }
            }
        }
    }

    private func drainUDP(session: IKESession) {
        while true {
            guard let inbound = try? session.receiveInbound(timeout: 0) else { break }
            switch inbound {
            case .keepalive:
                continue
            case .ike(let pkt):
                Log.debug("收到 IKE exchange=\(pkt.exchange) mid=\(pkt.messageID) len=\(pkt.raw.count)")
                if pkt.exchange == ExchangeType.informational.rawValue {
                    let payloads = session.informationalPayloads(pkt)
                    if payloads?.contains(where: { $0.type == PayloadType.delete.rawValue }) == true {
                        Log.line("网关发送 DELETE，准备重连")
                        sessionDead = true
                    }
                }
            case .esp(let data):
                guard let keys = session.espKeys else { continue }
                do {
                    let packet = try ESPEngine.decrypt(packet: data, keys: keys)
                    if !packet.isEmpty { _ = tun?.writePacket(packet) }
                } catch {
                    Log.debug("ESP 接收丢弃: \(error)")
                }
            }
        }
    }

    private func shutdown() {
        Log.line("正在关闭隧道...")
        routes?.cleanup()
        VPNStatus.clear()
        TunnelControl.clearStop()
        Log.line("已断开")
    }
}

func commandUp(_ o: Options) -> Int32 {
    guard UserEnv.isRoot else {
        print("错误: 创建 utun 和修改路由需要 root 权限。")
        print("请运行: sudo v5vpn up")
        return 2
    }
    if let existing = VPNStatus.read(), processAlive(existing.pid) {
        if o.daemon {
            print("已有隧道在运行 (PID \(existing.pid), \(existing.vip))")
            return 0
        }
        print("已有隧道在运行 (PID \(existing.pid), \(existing.vip))，请先执行 v5vpn down")
        return 1
    }
    do {
        let url = o.profilePath.map { URL(fileURLWithPath: $0) } ?? ProfileStore.defaultProfileURL
        if o.daemon && !o.daemonChild {
            // 优先交给 launchd（独立 coalition）；失败再退回 posix_spawn + setsid。
            let submitted = try submitDaemon(profilePath: url.standardizedFileURL.path,
                                             verbose: o.verbose)
            if !submitted {
                try spawnDaemon(profilePath: url.standardizedFileURL.path, verbose: o.verbose)
            }
            print("隧道守护进程已启动（日志: \(UserEnv.defaultLogPath)）")
            return 0
        }
        if o.daemonChild { detachDaemon() }
        let profile = try ProfileStore.load(from: url)
        let runner = TunnelRunner(profile: profile, verbose: o.verbose)
        try runner.run()
        return 0
    } catch {
        print("启动失败: \(error)")
        Log.line("启动失败: \(error)")
        VPNStatus.clear()
        return 1
    }
}

// MARK: - down / status / inspect / self-test

func processAlive(_ pid: Int32) -> Bool {
    if kill(pid, 0) == 0 { return true }
    return errno == EPERM
}

func commandDown() -> Int32 {
    guard let status = VPNStatus.read() else {
        print("没有正在运行的隧道")
        return 0
    }
    let pid = status.pid
    if !processAlive(pid) {
        print("隧道进程 \(pid) 已不存在，清理状态文件")
        VPNStatus.clear()
        return 0
    }

    // 优先走用户态停止文件，不需要管理员密码。
    TunnelControl.requestStop()
    for _ in 0..<120 {
        if !processAlive(pid) {
            VPNStatus.clear()
            TunnelControl.clearStop()
            print("隧道已停止")
            return 0
        }
        usleep(100_000)
    }
    TunnelControl.clearStop()

    // 兜底：有 root 权限时直接发 SIGTERM。
    if kill(pid, SIGTERM) != 0 {
        print("停止失败: \(String(cString: strerror(errno)))")
        print("请使用: sudo v5vpn down")
        return 1
    }
    print("已发送停止信号到进程 \(pid)")
    return 0
}

func commandStatus() -> Int32 {
    guard let s = VPNStatus.read() else {
        print("状态: 未连接")
        return 0
    }
    let alive = processAlive(s.pid)
    print("状态: \(alive ? s.state : "已退出")")
    print("  PID     : \(s.pid)")
    print("  虚拟 IP : \(s.vip)")
    print("  网关    : \(s.server)")
    print("  路由数  : \(s.routes)")
    print("  信息    : \(s.message)")
    if let t = Optional(s.startedAt), t > 0 {
        let d = Date(timeIntervalSince1970: TimeInterval(t))
        print("  启动时间: \(d)")
    }
    return alive ? 0 : 1
}

func commandInspect(_ path: String) -> Int32 {
    do {
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        let p = try IntegrationXML.parse(data: data, portalHost: PortalConstants.defaultHost,
                                         portalPort: PortalConstants.defaultPort,
                                         username: PortalConstants.defaultUsername)
        print("SESSION : \(p.sessionID)")
        print("SERVER  : \(p.serverID):\(p.ikePort)")
        print("VIP     : \(p.vip) \(p.vipMask)")
        print("PSK     : \(p.psk)")
        print("Lifetime: IKE \(p.ikeLifetime)s / ESP \(p.espLifetime)s")
        print("Routes  : \(p.routes.count)")
        for r in p.routes { print("  \(r)") }
        print("ADDRULE : \(p.addrRuleAddrs.count) addrs, \(p.addrRuleNames.count) names")
        print("Names   : \(p.addrRuleNames.joined(separator: ", "))")
        print("DNS     : \(p.dns.joined(separator: ", "))")
        return 0
    } catch {
        print("解析失败: \(error)")
        return 1
    }
}

func commandSelfTest() -> Int32 {
    do {
        // Portal AES vector
        let u = try Crypto.portalEncrypt("testuser", key: PortalConstants.portalKey,
                                         iv: PortalConstants.portalIV)
        precondition(u == "A+bqXo1VglmfMoTgUDadXQ==", "portal AES vector")
        let p = try Crypto.portalEncrypt("testpass123", key: PortalConstants.portalKey,
                                         iv: PortalConstants.portalIV)
        precondition(p == "KTe7D7Ahou+cCvmcU7l3WQ==", "portal AES vector 2")

        // DH
        let a = try DiffieHellman.generateKeyPair()
        let b = try DiffieHellman.generateKeyPair()
        let sa = try DiffieHellman.sharedSecret(privateExponent: a.privateExponent,
                                                peerPublicValue: b.publicValue)
        let sb = try DiffieHellman.sharedSecret(privateExponent: b.privateExponent,
                                                peerPublicValue: a.publicValue)
        precondition(sa == sb && sa.count == 128, "DH shared secret")

        // ADDRULE sizes from the capture.  The 188-byte case is exact; the
        // others are the non-aligned sizes from the reverse-engineering doc.
        let two: [(String, String)] = [("192.0.2.0", "255.255.255.0"),
                                       ("192.0.2.136", "255.255.255.255")]
        let r108 = PayloadBuilder.AddressRule(vip: "1.1.64.118", addrs: two, names: ["招采平台"])
        precondition(r108.messageLength == 108, "ADDRULE 108, got \(r108.messageLength)")
        let r124 = PayloadBuilder.AddressRule(vip: "1.1.64.118", addrs: two,
                                              names: ["招采平台", "电子档案"])
        precondition(r124.messageLength == 124, "ADDRULE 124, got \(r124.messageLength)")

        var six = two
        six += [("10.0.1.1", "255.255.255.255"), ("10.0.1.2", "255.255.255.255"),
                ("10.0.1.3", "255.255.255.255"), ("10.0.1.4", "255.255.255.255")]
        let r156 = PayloadBuilder.AddressRule(vip: "1.1.64.118", addrs: six,
                                              names: ["招采平台", "电子档案"])
        precondition(r156.messageLength == 156, "ADDRULE 156, got \(r156.messageLength)")

        var eleven = six
        eleven += [("10.0.2.1", "255.255.255.255"), ("10.0.2.2", "255.255.255.255"),
                   ("10.0.2.3", "255.255.255.255"), ("10.0.2.4", "255.255.255.255"),
                   ("10.0.2.5", "255.255.255.255")]
        let r188 = PayloadBuilder.AddressRule(vip: "1.1.64.118", addrs: eleven,
                                              names: ["招采平台", "电子档案", "11"])
        precondition(r188.messageLength == 188, "ADDRULE 188, got \(r188.messageLength)")

        print("self-test OK: AES / DH / ADDRULE 108-124-156-188 (cap 188)")
        return 0
    } catch {
        print("self-test 失败: \(error)")
        return 1
    }
}

// MARK: - ESP data path test（无需 root）

enum ICMPv4 {
    static func checksum(_ data: Data) -> UInt16 {
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < data.count {
            sum += UInt32(data[data.startIndex + i]) << 8 | UInt32(data[data.startIndex + i + 1])
            i += 2
        }
        if i < data.count { sum += UInt32(data[data.startIndex + i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        return UInt16(~sum & 0xFFFF)
    }

    static func innerPacket(src: String, dst: String, ident: UInt16, seq: UInt16) -> Data {
        var icmp = Data([8, 0, 0, 0])           // echo request
        icmp.appendUInt16BE(ident)
        icmp.appendUInt16BE(seq)
        icmp.append(contentsOf: Array("v5vpn-macos".utf8))
        let ck = checksum(icmp)
        icmp[icmp.startIndex + 2] = UInt8(ck >> 8)
        icmp[icmp.startIndex + 3] = UInt8(ck & 0xFF)

        var ip = Data([0x45, 0x00])
        ip.appendUInt16BE(UInt16(20 + icmp.count))
        ip.appendUInt16BE(ident)
        ip.appendUInt16BE(0)
        ip.append(64)                            // TTL
        ip.append(1)                             // ICMP
        ip.appendUInt16BE(0)                     // checksum placeholder
        ip.append(contentsOf: IPv4.parse(src))
        ip.append(contentsOf: IPv4.parse(dst))
        let ipck = checksum(ip)
        ip[ip.startIndex + 10] = UInt8(ipck >> 8)
        ip[ip.startIndex + 11] = UInt8(ipck & 0xFF)
        return ip + icmp
    }

    static func describe(_ packet: Data) -> String {
        guard packet.count >= 20, (packet[packet.startIndex] >> 4) == 4 else {
            return "非 IPv4 内层报文 \(packet.count) 字节"
        }
        let ihl = Int(packet[packet.startIndex] & 0x0F) * 4
        let proto = packet[packet.startIndex + 9]
        let src = "\(packet[packet.startIndex + 12]).\(packet[packet.startIndex + 13]).\(packet[packet.startIndex + 14]).\(packet[packet.startIndex + 15])"
        let dst = "\(packet[packet.startIndex + 16]).\(packet[packet.startIndex + 17]).\(packet[packet.startIndex + 18]).\(packet[packet.startIndex + 19])"
        var extra = ""
        if proto == 1, packet.count >= ihl + 1 {
            let t = packet[packet.startIndex + ihl]
            extra = " ICMP type=\(t)"
        }
        return "\(src) -> \(dst) proto=\(proto)\(extra) len=\(packet.count)"
    }
}

func commandESPPing(_ o: Options) -> Int32 {
    guard let target = o.positionals.first else {
        print("用法: v5vpn esp-ping <ip> [--count 3] [--esp-port 1194|4500] [--profile p.json]")
        return 2
    }
    do {
        let url = o.profilePath.map { URL(fileURLWithPath: $0) } ?? ProfileStore.defaultProfileURL
        let p = try ProfileStore.load(from: url)
        let session = try IKESession(profile: p, verbose: o.verbose) { print("[ike] \($0)") }
        try session.handshake()
        guard session.espKeys != nil else {
            print("ESP SA 未建立")
            return 1
        }
        let espPort = UInt16(ProcessInfo.processInfo.environment["V5VPN_ESP_PORT"] ?? "") ?? 1194
        print("隧道已建立：VIP \(p.vip) -> \(target)，ESP 发往 \(p.ikeHost):\(espPort)")
        var espTransport: UDPTransport?
        if espPort != UInt16(p.ikePort) {
            espTransport = try UDPTransport(host: p.ikeHost, port: espPort, log: { _ in })
        }
        var received = false
        for i in 1...3 {
            let inner = ICMPv4.innerPacket(src: p.vip, dst: target,
                                           ident: UInt16(truncatingIfNeeded: getpid()),
                                           seq: UInt16(i))
            let esp = try session.espEncrypt(inner)
            if let t = espTransport { try t.send(esp) } else { try session.sendESP(inner) }
            print("已发送 ICMP echo #\(i)（内层 \(inner.count) 字节 / ESP \(esp.count) 字节）")

            let deadline = Date().addingTimeInterval(2)
            while Date() < deadline {
                guard let inbound = try session.receiveInbound(timeout: 0.5) else { continue }
                switch inbound {
                case .esp(let data):
                    guard let keys = session.espKeys else { continue }
                    do {
                        let reply = try ESPEngine.decrypt(packet: data, keys: keys)
                        print("收到 ESP 回包：\(ICMPv4.describe(reply))")
                        received = true
                    } catch {
                        print("ESP 回包解密失败: \(error)")
                    }
                case .ike(let pkt):
                    print("收到 IKE exchange=\(pkt.exchange) mid=\(pkt.messageID)")
                case .keepalive:
                    break
                }
                if received { break }
            }
            if received { break }
        }
        return received ? 0 : 1
    } catch {
        print("esp-ping 失败: \(error)")
        return 1
    }
}

// MARK: - entry

let argv = Array(CommandLine.arguments.dropFirst())
guard let command = argv.first else {
    usage()
    exit(2)
}
let options = parseOptions(Array(argv.dropFirst()))
switch command {
case "login": exit(commandLogin(options))
case "probe": exit(commandProbe(options))
case "auth-check": exit(commandAuthCheck(options))
case "web-auth-check": exit(commandWebAuthCheck(options))
case "ike-test": exit(commandIKETest(options))
case "install-helper": exit(commandInstallHelper())
case "uninstall-helper": exit(commandUninstallHelper())
case "esp-ping": exit(commandESPPing(options))
case "import":
    guard let path = options.positionals.first else {
        print("用法: v5vpn import <intergration.xml> [--profile out.json]")
        exit(2)
    }
    exit(commandImport(path, options))
case "up": exit(commandUp(options))
case "down": exit(commandDown())
case "status": exit(commandStatus())
case "inspect":
    guard let path = options.positionals.first else {
        print("用法: v5vpn inspect <xml>")
        exit(2)
    }
    exit(commandInspect(path))
case "self-test": exit(commandSelfTest())
case "help", "-h", "--help": usage(); exit(0)
default:
    print("未知命令: \(command)")
    usage()
    exit(2)
}
