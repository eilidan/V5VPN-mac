import SwiftUI
import AppKit
import V5VPNCore

@main
struct V5VPNApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var model = AppModel.shared

    var body: some Scene {
        Window("V5VPN", id: "main") {
            ContentView()
                .environmentObject(model)
                .frame(width: 820, height: 640)
                .onAppear { model.start() }
        }
        .windowResizability(.contentSize)

        MenuBarExtra {
            MenuBarMenu().environmentObject(model)
        } label: {
            Image(systemName: model.connected ? "lock.shield.fill" : "lock.shield")
        }
        .menuBarExtraStyle(.menu)
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        AppModel.shared.start()
        NSApp.activate(ignoringOtherApps: true)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) {
            NSApp.windows.first?.makeKeyAndOrderFront(nil)
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationWillTerminate(_ notification: Notification) {
        TunnelControl.requestStop()
    }
}

struct MenuBarMenu: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Text(model.connected
             ? "已连接 · \(model.vip)"
             : (model.loggedIn ? "已登录 · 未连接" : "未登录"))
        Divider()
        if model.connected || model.reconnecting {
            Button(model.stopping ? "断开中…" : "断开 VPN") { model.disconnect() }
                .disabled(model.stopping)
        } else if model.loggedIn {
            Button(model.connecting ? "连接中…" : "连接内网") { model.startTunnel() }
                .disabled(model.connecting)
        }
        Button("打开主窗口") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }
        Divider()
        Button("退出 V5VPN") { model.quit() }
    }
}

// MARK: - State

enum Screen {
    case login
    case connecting
    case home
}

enum HelperState {
    case missing
    case outdated
    case ready
}

final class AppModel: ObservableObject {
    static let shared = AppModel()

    // 登录表单
    @Published var host = PortalConstants.defaultHost
    @Published var port = "\(PortalConstants.defaultPort)"
    @Published var username = PortalConstants.defaultUsername
    @Published var password = ""

    // 短信
    @Published var needSMS = false
    @Published var smsSent = false
    @Published var smsError = ""
    @Published var smsCountdown = 0
    @Published var maskedPhone = ""
    @Published var smsTimeout = 60
    @Published var smsCode = ""

    // 页面/隧道状态
    @Published var screen: Screen = .login
    @Published var loggedIn = false
    @Published var busy = false
    @Published var connecting = false
    @Published var stopping = false
    @Published var connected = false
    @Published var reconnecting = false
    @Published var vip = ""
    @Published var resources: [WebResource] = []
    @Published var profileSummary = ""
    @Published var loginNotice = ""

    // 弹层
    @Published var showSettings = false
    @Published var showLog = false
    @Published var errorMessage = ""
    @Published var logText = ""
    @Published var confirmLogout = false
    @Published var helperState: HelperState = .missing
    @Published var settingsError = ""

    private var client: PortalClient?
    private var challenge: SMSChallenge?
    private var smsDeadline: Date?
    private var timer: Timer?
    private var connectDeadline: Date?
    private let profileURL = ProfileStore.defaultProfileURL

    func start() {
        guard timer == nil else { return }
        let exists = FileManager.default.fileExists(atPath: profileURL.path)
        if exists { loadProfile() }
        screen = loggedIn ? .home : .login

        // 密码保存在本机 0600 文件里（不用钥匙串），勾选“记住密码”后不再询问。
        if let c = CredentialStore.load() {
            if host.isEmpty { host = c.host }
            if username.isEmpty { username = c.username }
            if c.port > 0 { port = "\(c.port)" }
            if password.isEmpty, Self.credentialMatches(c, host: host, user: username) {
                password = c.password
            }
        }

        refresh()
        refreshHelperState()
        // 仅用于截图/调试：V5VPN_DEBUG_SETTINGS=1 启动时打开设置面板。
        if ProcessInfo.processInfo.environment["V5VPN_DEBUG_SETTINGS"] == "1" {
            showSettings = true
        }
        timer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            self?.refresh()
        }

        // 启动时静默检查门户会话；过期就直接回登录页（不弹错误窗口）。
        if loggedIn, let p = try? ProfileStore.load() {
            DispatchQueue.global(qos: .utility).async { [weak self] in
                guard let self else { return }
                if case .expired = self.portalSessionState(p) {
                    DispatchQueue.main.async {
                        guard !self.connected else { return }
                        self.loggedIn = false
                        self.screen = .login
                        self.loginNotice = "门户会话已过期，请重新登录"
                    }
                }
            }
        }
    }

    deinit { timer?.invalidate() }

    private func loadProfile() {
        guard let p = try? ProfileStore.load() else { return }
        if host.isEmpty { host = p.portalHost }
        if username.isEmpty { username = p.username }
        if p.portalPort > 0 { port = "\(p.portalPort)" }
        resources = p.webResources ?? []
        loggedIn = true
        if !p.vip.isEmpty { vip = p.vip }
        profileSummary = "\(p.username) · \(p.routes.count) 条路由 · \(p.addrRuleNames.count) 个策略"
    }

    private func reloadResources() {
        guard let p = try? ProfileStore.load() else { return }
        resources = p.webResources ?? []
    }

    // MARK: - 登录

    func login() {
        guard !busy else { return }
        guard !host.trimmingCharacters(in: .whitespaces).isEmpty else {
            showSettings = true
            return
        }
        guard !username.trimmingCharacters(in: .whitespaces).isEmpty else {
            errorMessage = "请输入账号"
            showLog = true
            return
        }
        busy = true
        errorMessage = ""
        loginNotice = ""

        let host = self.host
        let port = Int(self.port) ?? PortalConstants.defaultPort
        let user = self.username
        var pwd = self.password

        if pwd.isEmpty,
           let saved = CredentialStore.password(user: user, host: host, port: port) {
            pwd = saved
            password = saved
        }

        DispatchQueue.global().async {
            guard !pwd.isEmpty else {
                DispatchQueue.main.async {
                    self.busy = false
                    self.errorMessage = "请输入密码"
                    self.showLog = true
                }
                return
            }
            DispatchQueue.main.async { self.password = pwd }

            do {
                let c = PortalClient(host: host, port: port, timeout: 25, verbose: true)
                self.client = c
                let r = try c.loginPassword(username: user, password: pwd)

                if r.code == PortalConstants.codeNeedSMS {
                    DispatchQueue.main.async {
                        self.busy = false
                        self.needSMS = true
                        self.smsSent = false
                        self.smsError = ""
                        self.smsCode = ""
                        self.smsCountdown = 0
                        self.maskedPhone = ""
                        // 需求：点登录后自动发送验证码
                        self.sendSMS()
                    }
                    return
                }
                guard r.isOK else {
                    throw PortalError.result(code: r.code, message: r.message)
                }
                try self.finishLogin(c, user: user, password: pwd, host: host, port: port)
            } catch {
                DispatchQueue.main.async {
                    self.busy = false
                    self.showError("登录失败：\(error)")
                }
            }
        }
    }

    func sendSMS() {
        guard let c = client else { return }
        busy = true
        smsError = ""
        DispatchQueue.global().async {
            do {
                let ch = try c.sendSMS()
                self.challenge = ch
                DispatchQueue.main.async {
                    self.busy = false
                    self.smsSent = true
                    self.maskedPhone = ch.maskedPhone
                    self.smsTimeout = ch.timeout
                    self.smsDeadline = Date().addingTimeInterval(TimeInterval(ch.timeout))
                    self.smsCountdown = ch.timeout
                }
            } catch {
                DispatchQueue.main.async {
                    self.busy = false
                    self.smsError = "发送验证码失败：\(error)"
                }
            }
        }
    }

    func resendSMS() {
        guard smsCountdown == 0, !busy else { return }
        sendSMS()
    }

    func submitSMS() {
        guard let c = client, !smsCode.isEmpty, !busy else { return }
        busy = true
        smsError = ""
        let code = smsCode
        let user = username
        let pwd = password
        let host = self.host
        let port = Int(self.port) ?? PortalConstants.defaultPort
        DispatchQueue.global().async {
            do {
                try c.verifySMS(code)
                try self.finishLogin(c, user: user, password: pwd, host: host, port: port)
            } catch {
                DispatchQueue.main.async {
                    self.busy = false
                    self.smsError = "验证失败：\(error)"
                }
            }
        }
    }

    func cancelSMS() {
        needSMS = false
        smsSent = false
        smsCode = ""
        smsError = ""
        busy = false
        client = nil
        screen = .login
    }

    private func finishLogin(_ c: PortalClient, user: String, password: String,
                             host: String, port: Int) throws {
        let xml = try c.fetchIntegration()
        let profile = try IntegrationXML.parse(data: xml, portalHost: host,
                                               portalPort: port, username: user)
        try ProfileStore.save(profile)
        CredentialStore.save(username: user, host: host, port: port, password: password)

        DispatchQueue.main.async {
            self.busy = false
            self.needSMS = false
            self.smsSent = false
            self.smsCode = ""
            self.smsError = ""
            self.smsCountdown = 0
            self.smsDeadline = nil
            self.loggedIn = true
            self.loginNotice = ""
            self.resources = profile.webResources ?? []
            self.profileSummary = "\(profile.username) · \(profile.routes.count) 条路由"
            self.screen = .connecting
            self.startTunnel()
        }
    }

    // MARK: - 隧道

    func startTunnel() {
        guard loggedIn, !connecting else { return }
        connecting = true
        // 关键：清掉上一次遗留的 deadline，否则新一次连接会立刻被判超时。
        connectDeadline = nil
        errorMessage = ""
        if screen != .connecting { screen = .connecting }
        let cli = cliPath()
        let profile = profileURL.path

        DispatchQueue.global().async {
            // 清理旧版本遗留在“用户域”的同名 launchd job
            let rm = Process()
            rm.executableURL = URL(fileURLWithPath: "/bin/launchctl")
            rm.arguments = ["remove", "com.v5vpn.tunnel"]
            rm.standardOutput = Pipe(); rm.standardError = Pipe()
            try? rm.run(); rm.waitUntilExit()

            // 会话过期就不要白跑一次 IKE
            if let p = try? ProfileStore.load() {
                switch self.portalSessionState(p) {
                case .expired:
                    DispatchQueue.main.async {
                        self.connecting = false
                        self.screen = .login
                        self.loggedIn = false
                        self.loginNotice = "门户会话已过期，请重新登录"
                    }
                    return
                default:
                    break
                }
            }

            let state = self.computeHelperState()
            Log.line("连接流程: helper 状态 = \(state), profile = \(profile)")
            // 确保特权 helper 已安装且与当前版本一致（只需一次管理员授权）
            if state != .ready {
                let script = "#!/bin/sh\n'\(cli)' install-helper"
                do {
                    _ = try self.runAsAdmin(script)
                    DispatchQueue.main.async { self.helperState = self.computeHelperState() }
                } catch {
                    DispatchQueue.main.async {
                        self.connectDeadline = nil
                        self.connecting = false
                        self.screen = .home
                        self.showError("安装特权辅助工具失败：\(error)\n（首次连接需要一次管理员授权；之后不再需要）")
                    }
                    return
                }
            }

            Log.line("连接流程: 调用 setuid helper")
            // 已安装：直接调用 setuid helper，不再弹管理员密码
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: Self.helperInstallPath)
            proc.arguments = [profile]
            let errPipe = Pipe()
            proc.standardError = errPipe
            proc.standardOutput = Pipe()
            do {
                try proc.run()
                proc.waitUntilExit()
                if proc.terminationStatus != 0 {
                    let msg = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(),
                                     encoding: .utf8) ?? ""
                    throw NSError(domain: "V5VPN", code: Int(proc.terminationStatus),
                                  userInfo: [NSLocalizedDescriptionKey:
                                                msg.isEmpty ? "辅助工具退出码 \(proc.terminationStatus)" : msg])
                }
                Log.line("连接流程: helper 已返回，等待隧道状态")
                DispatchQueue.main.async {
                    self.connectDeadline = Date().addingTimeInterval(25)
                    self.reloadResources()
                }
            } catch {
                // 辅助工具不可用时回退到一次性的管理员授权启动，
                // 保证即使 setuid 被系统策略拦截也能连上。
                let fallback = "#!/bin/sh\n'\(cli)' up --daemon --profile '\(profile)'"
                do {
                    _ = try self.runAsAdmin(fallback)
                    DispatchQueue.main.async {
                        self.connectDeadline = Date().addingTimeInterval(25)
                        self.reloadResources()
                    }
                } catch let fallbackError {
                    DispatchQueue.main.async {
                        self.connectDeadline = nil
                        self.connecting = false
                        self.screen = .home
                        self.showError("启动隧道失败：\(error)\n回退启动也失败：\(fallbackError)")
                    }
                }
            }
        }
    }

    func disconnect() {
        guard !stopping else { return }
        stopping = true
        let cli = cliPath()
        DispatchQueue.global().async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: cli)
            p.arguments = ["down"]
            p.standardOutput = Pipe()
            p.standardError = Pipe()
            try? p.run()
            p.waitUntilExit()
            DispatchQueue.main.async {
                self.stopping = false
                self.connected = false
                self.reconnecting = false
                self.vip = ""
            }
        }
    }

    func logout() {
        confirmLogout = false
        TunnelControl.requestStop()
        let cli = cliPath()
        let url = profileURL
        // 立即回到登录界面
        screen = .login
        loggedIn = false
        connected = false
        reconnecting = false
        vip = ""
        resources = []
        profileSummary = ""
        smsCode = ""
        needSMS = false
        smsSent = false
        loginNotice = "已退出登录"

        DispatchQueue.global().async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: cli)
            p.arguments = ["down"]
            p.standardOutput = Pipe()
            p.standardError = Pipe()
            try? p.run()
            p.waitUntilExit()
            try? FileManager.default.removeItem(at: url)
        }
    }

    func quit() {
        TunnelControl.requestStop()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
            NSApp.terminate(nil)
        }
    }

    // MARK: - 状态刷新

    func refresh() {
        let status = VPNStatus.read()
        let alive: Bool
        if let s = status {
            alive = kill(s.pid, 0) == 0 || errno == EPERM
        } else {
            alive = false
        }
        let nowConnected = alive && status?.state == "connected"
        let nowReconnecting = alive && status?.state == "connecting"

        if nowConnected != connected { connected = nowConnected }
        if nowReconnecting != reconnecting { reconnecting = nowReconnecting }
        let newVIP = (alive ? status?.vip : nil) ?? ""
        if newVIP != vip { vip = newVIP }

        if nowConnected {
            connectDeadline = nil
            if screen == .connecting {
                screen = .home
                connecting = false
            }
        } else if screen == .connecting, connecting, let deadline = connectDeadline,
                  Date() > deadline {
            connectDeadline = nil
            connecting = false
            screen = .home
            showError("隧道启动超时。请查看日志，或确认管理员授权弹窗是否已确认。")
        }

        if needSMS, let deadline = smsDeadline {
            let remaining = max(0, Int(deadline.timeIntervalSinceNow.rounded(.up)))
            if remaining != smsCountdown {
                DispatchQueue.main.async { self.smsCountdown = remaining }
            }
        }

        readLog()
    }

    private func readLog() {
        guard let text = try? String(contentsOfFile: UserEnv.defaultLogPath, encoding: .utf8) else { return }
        let tail = text.count > 12000 ? String(text.suffix(12000)) : text
        if tail != logText { logText = tail }
    }

    func showError(_ message: String) {
        errorMessage = message
        readLog()
        showLog = true
    }

    // MARK: - helpers

    static func credentialMatches(_ c: SavedCredential, host: String, user: String) -> Bool {
        (host.isEmpty || c.host == host) && (user.isEmpty || c.username == user)
    }

    private enum SessionState { case alive, expired, unknown }

    /// 用 check/session 判断门户会话是否仍然有效（不阻塞主线程）。
    private func portalSessionState(_ p: Profile) -> SessionState {
        let url = "https://\(p.portalHost):\(p.portalPort)/vpn/user/check/session?key=hostId"
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        proc.arguments = ["-k", "-sS", "--noproxy", "*", "--max-time", "8",
                          "-H", "Cookie: VSG_SESSIONID=\(p.sessionID)", url]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = Pipe()
        do {
            try proc.run()
            proc.waitUntilExit()
        } catch {
            return .unknown
        }
        let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(),
                         encoding: .utf8) ?? ""
        if out.contains("0x00000000") { return .alive }
        if out.contains("0x80000014") || out.contains("0x80000016") { return .expired }
        return .unknown
    }

    static let helperInstallPath = "/Library/PrivilegedHelperTools/com.v5vpn.helper"
    private static let installedCLIPath = "/Library/PrivilegedHelperTools/v5vpn"

    private func bundledHelperPath() -> String {
        let inBundle = Bundle.main.bundleURL
            .appendingPathComponent("Contents/Helpers/v5vpn-helper").path
        if FileManager.default.isExecutableFile(atPath: inBundle) { return inBundle }
        if let exe = Bundle.main.executableURL {
            return exe.deletingLastPathComponent()
                .appendingPathComponent("v5vpn-helper").path
        }
        return inBundle
    }

    private func hashFile(_ path: String) -> String? {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else { return nil }
        return SHA256.hash(data)
    }

    func computeHelperState() -> HelperState {
        guard FileManager.default.fileExists(atPath: Self.helperInstallPath),
              FileManager.default.fileExists(atPath: Self.installedCLIPath) else {
            return .missing
        }
        // setuid 位/属主必须正确，否则 helper 无法以 root 运行。
        let attrs = try? FileManager.default.attributesOfItem(atPath: Self.helperInstallPath)
        let mode = (attrs?[.posixPermissions] as? Int) ?? 0
        let owner = (attrs?[.ownerAccountID] as? Int) ?? -1
        guard owner == 0, (mode & 0o4000) != 0 else { return .outdated }

        guard let installedHelper = hashFile(Self.helperInstallPath),
              let bundledHelper = hashFile(bundledHelperPath()),
              let installedCLI = hashFile(Self.installedCLIPath),
              let bundledCLI = hashFile(cliPath()) else {
            return .outdated
        }
        let result: HelperState = (installedHelper == bundledHelper && installedCLI == bundledCLI)
            ? .ready : .outdated
        Log.line("helper 检查: mode=\(String(mode, radix: 8)) uid=\(owner) "
                 + "ih=\(installedHelper.prefix(8)) bh=\(bundledHelper.prefix(8)) "
                 + "ic=\(installedCLI.prefix(8)) bc=\(bundledCLI.prefix(8)) -> \(result)")
        return result
    }

    func refreshHelperState() {
        let state = computeHelperState()
        if state != helperState { helperState = state }
    }

    var helperStatusText: String {
        switch helperState {
        case .missing: return "未安装"
        case .outdated: return "需要更新"
        case .ready: return "已安装"
        }
    }

    func installHelper() {
        settingsError = ""
        let cli = cliPath()
        let script = "#!/bin/sh\n'\(cli)' install-helper"
        DispatchQueue.global().async {
            do {
                _ = try self.runAsAdmin(script)
                DispatchQueue.main.async {
                    self.refreshHelperState()
                    if self.helperState != .ready {
                        self.settingsError = "安装后校验失败，请重试"
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    self.settingsError = "安装失败：\(error)"
                }
            }
        }
    }

    func uninstallHelper() {
        settingsError = ""
        let cli = cliPath()
        let script = "#!/bin/sh\n'\(cli)' uninstall-helper"
        DispatchQueue.global().async {
            do {
                _ = try self.runAsAdmin(script)
                DispatchQueue.main.async {
                    self.refreshHelperState()
                }
            } catch {
                DispatchQueue.main.async {
                    self.settingsError = "卸载失败：\(error)"
                }
            }
        }
    }

    private func cliPath() -> String {
        let helper = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/v5vpn")
        if FileManager.default.isExecutableFile(atPath: helper.path) { return helper.path }
        if let exe = Bundle.main.executableURL {
            return exe.deletingLastPathComponent().appendingPathComponent("v5vpn").path
        }
        return "/usr/local/bin/v5vpn"
    }

    private func runAsAdmin(_ script: String) throws -> String {
        let path = NSTemporaryDirectory() + "v5vpn-\(UUID().uuidString).sh"
        try script.write(toFile: path, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: path)
        let applescript = "do shell script \"/bin/sh '\(path)'\" with administrator privileges"
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        p.arguments = ["-e", applescript]
        let out = Pipe(), err = Pipe()
        p.standardOutput = out
        p.standardError = err
        try p.run()
        p.waitUntilExit()
        let errText = String(data: err.fileHandleForReading.readDataToEndOfFile(),
                             encoding: .utf8) ?? ""
        if p.terminationStatus != 0 {
            throw NSError(domain: "V5VPN", code: Int(p.terminationStatus),
                          userInfo: [NSLocalizedDescriptionKey:
                                        errText.isEmpty ? "管理员授权被取消" : errText])
        }
        return String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
    }
}

// MARK: - Root

struct ContentView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        ZStack {
            LinearGradient(
                colors: [Color(nsColor: .windowBackgroundColor),
                         Color.accentColor.opacity(0.07)],
                startPoint: .topLeading, endPoint: .bottomTrailing
            )
            .ignoresSafeArea()

            switch model.screen {
            case .login:
                LoginView()
            case .connecting:
                ConnectingView()
            case .home:
                HomeView()
            }
        }
        .frame(width: 820, height: 640)
        .sheet(isPresented: $model.needSMS) {
            SMSView().environmentObject(model)
        }
        .sheet(isPresented: $model.showSettings) {
            SettingsView().environmentObject(model)
        }
        .sheet(isPresented: $model.showLog) {
            LogView().environmentObject(model)
        }
        .confirmationDialog("注销登录？", isPresented: $model.confirmLogout) {
            Button("注销登录", role: .destructive) { model.logout() }
            Button("取消", role: .cancel) {}
        } message: {
            Text("注销会断开 VPN 并清除本机保存的会话，下次登录需要重新短信验证。")
        }
    }
}

// MARK: - 登录

struct LoginView: View {
    @EnvironmentObject var model: AppModel
    @FocusState private var focused: Field?

    enum Field { case user, password }

    var body: some View {
        VStack(spacing: 0) {
            Spacer()

            VStack(spacing: 20) {
                Image(nsImage: NSApp.applicationIconImage)
                    .resizable()
                    .frame(width: 78, height: 78)

                VStack(spacing: 5) {
                    Text("登录到中国机械总院")
                        .font(.system(size: 25, weight: .semibold, design: .rounded))
                    Text("V5VPN 安全接入").font(.callout).foregroundStyle(.secondary)
                }

                VStack(spacing: 10) {
                    field("账号", text: $model.username, secure: false)
                        .focused($focused, equals: .user)
                    field("密码", text: $model.password, secure: true)
                        .focused($focused, equals: .password)
                        .onSubmit { model.login() }
                }


                Button {
                    model.login()
                } label: {
                    HStack(spacing: 8) {
                        if model.busy { ProgressView().controlSize(.small) }
                        Text(model.busy ? "登录中…" : "登录")
                            .frame(maxWidth: .infinity)
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(model.busy || model.username.isEmpty || model.password.isEmpty)
                .keyboardShortcut(.defaultAction)

                if !model.loginNotice.isEmpty {
                    Text(model.loginNotice)
                        .font(.caption)
                        .foregroundStyle(.orange)
                }

                Text("登录后网关会向绑定手机号发送短信验证码。")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
            .padding(34)
            .frame(width: 390)
            .background(.regularMaterial,
                        in: RoundedRectangle(cornerRadius: 22, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 22, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.06))
            )
            .shadow(color: .black.opacity(0.10), radius: 28, y: 14)

            Spacer()

            HStack {
                Button {
                    model.showSettings = true
                } label: {
                    Label("设置", systemImage: "gearshape")
                }
                .buttonStyle(.borderless)
                .foregroundStyle(.secondary)

                Spacer()

                Text("V5VPN for macOS")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 18)
        }
        .onAppear {
            focused = model.username.isEmpty ? .user : .password
        }
    }

    @ViewBuilder
    private func field(_ title: String, text: Binding<String>, secure: Bool) -> some View {
        Group {
            if secure {
                SecureField(title, text: text)
            } else {
                TextField(title, text: text)
            }
        }
        .textFieldStyle(.plain)
        .padding(.horizontal, 14)
        .frame(height: 44)
        .background(Color(nsColor: .textBackgroundColor).opacity(0.75),
                    in: RoundedRectangle(cornerRadius: 11, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.08))
        )
    }
}

// MARK: - 连接中

struct ConnectingView: View {
    var body: some View {
        VStack(spacing: 18) {
            ProgressView()
                .controlSize(.large)
            Text("正在连接内网…").font(.title3.weight(.semibold))
            Text("首次连接需要在系统弹窗中输入管理员密码\n用于创建 utun、写入路由与 DNS。")
                .font(.callout)
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
        }
    }
}

// MARK: - 首页

struct HomeView: View {
    @EnvironmentObject var model: AppModel

    private let columns = [GridItem(.adaptive(minimum: 220), spacing: 14)]

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            header
            statusCard

            HStack {
                Text("快捷入口").font(.headline)
                Spacer()
                if !model.resources.isEmpty {
                    Text("\(model.resources.count) 个资源")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            if model.resources.isEmpty {
                emptyResources
            } else {
                ScrollView {
                    LazyVGrid(columns: columns, spacing: 14) {
                        ForEach(model.resources) { resource in
                            ResourceCard(resource: resource)
                        }
                    }
                    .padding(.vertical, 2)
                }
            }

            Spacer(minLength: 0)
        }
        .padding(24)
    }

    private var header: some View {
        HStack(spacing: 12) {
            Image(nsImage: NSApp.applicationIconImage)
                .resizable()
                .frame(width: 42, height: 42)

            VStack(alignment: .leading, spacing: 2) {
                Text("V5VPN").font(.title2.bold())
                Text(model.vip.isEmpty
                     ? "已登录 · \(model.username)"
                     : "已登录 · \(model.username) · VIP \(model.vip)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Button {
                model.showSettings = true
            } label: {
                Image(systemName: "gearshape")
            }
            .buttonStyle(.borderless)
            .help("设置")

            Menu {
                Button("注销登录", role: .destructive) { model.confirmLogout = true }
                Button("打开运行日志") {
                    NSWorkspace.shared.open(URL(fileURLWithPath: UserEnv.defaultLogPath))
                }
            } label: {
                Image(systemName: "person.crop.circle")
                    .font(.system(size: 18))
                    .foregroundStyle(.secondary)
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
        }
    }

    private var statusCard: some View {
        HStack(spacing: 14) {
            Circle()
                .fill(model.connected ? Color.green
                      : (model.reconnecting ? Color.orange : Color.secondary.opacity(0.4)))
                .frame(width: 10, height: 10)

            VStack(alignment: .leading, spacing: 2) {
                Text(model.connected ? "已连接"
                     : (model.reconnecting ? "重连中" : "未连接"))
                    .font(.headline)
                Text(model.connected ? "内网流量已通过加密隧道"
                     : "连接后即可访问下方资源")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            if model.connected || model.reconnecting {
                Button(model.stopping ? "断开中…" : "断开 VPN") {
                    model.disconnect()
                }
                .disabled(model.stopping)
            } else {
                Button(model.connecting ? "连接中…" : "连接内网") {
                    model.startTunnel()
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.connecting)
            }
        }
        .padding(16)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))
        .overlay(
            RoundedRectangle(cornerRadius: 14)
                .strokeBorder(Color.primary.opacity(0.05))
        )
    }

    private var emptyResources: some View {
        VStack(spacing: 8) {
            Image(systemName: "square.grid.2x2")
                .font(.system(size: 28))
                .foregroundStyle(.tertiary)
            Text("暂无快捷资源")
                .font(.callout.weight(.medium))
            Text("请注销后重新登录，以同步门户首页的资源列表。")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
        .padding(36)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))
    }
}

struct ResourceCard: View {
    let resource: WebResource
    @State private var hover = false

    var body: some View {
        Button {
            if let url = URL(string: resource.url) {
                NSWorkspace.shared.open(url)
            }
        } label: {
            HStack(spacing: 12) {
                Image(systemName: "globe")
                    .font(.title3)
                    .foregroundStyle(.tint)
                    .frame(width: 36, height: 36)
                    .background(Color.accentColor.opacity(0.12),
                                in: RoundedRectangle(cornerRadius: 10, style: .continuous))

                VStack(alignment: .leading, spacing: 3) {
                    Text(resource.name)
                        .font(.system(size: 14, weight: .medium))
                        .lineLimit(1)
                    Text(hostText)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Spacer(minLength: 0)

                Image(systemName: "arrow.up.forward")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor).opacity(hover ? 1 : 0.55),
                        in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(Color.primary.opacity(hover ? 0.14 : 0.05))
            )
        }
        .buttonStyle(.plain)
        .onHover { hover = $0 }
    }

    private var hostText: String {
        guard let u = URL(string: resource.url), let host = u.host else { return resource.url }
        if let port = u.port { return "\(host):\(port)" }
        return host
    }
}

// MARK: - 设置

struct SettingsView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var appeared = false

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack {
                Text("设置").font(.title3.bold())
                Spacer()
                Button {
                    dismiss()
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }

            VStack(alignment: .leading, spacing: 7) {
                Text("门户地址").font(.caption).foregroundStyle(.secondary)
                TextField("vpn.example.com", text: $model.host)
                    .textFieldStyle(.roundedBorder)
                Text("端口").font(.caption).foregroundStyle(.secondary)
                TextField("8899", text: $model.port)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 120)
            }

            Text("门户地址只用于登录；修改后需要重新登录。已保存的隧道配置不会自动更新。")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            Divider()

            VStack(alignment: .leading, spacing: 7) {
                HStack {
                    Text("特权辅助工具").font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Text(model.helperStatusText)
                        .font(.caption)
                        .foregroundStyle(model.helperState == .ready ? .green : .orange)
                }
                HStack(spacing: 10) {
                    Button(model.helperState == .ready ? "重新安装" : "安装") {
                        model.installHelper()
                    }
                    if model.helperState == .ready {
                        Button("卸载") { model.uninstallHelper() }
                    }
                }
                Text("安装一次后，连接 VPN 不再需要输入电脑密码。")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                if !model.settingsError.isEmpty {
                    Text(model.settingsError)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            Divider()

            HStack {
                Button("打开运行日志") {
                    NSWorkspace.shared.open(URL(fileURLWithPath: UserEnv.defaultLogPath))
                }
                Spacer()
                Button("完成") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .frame(width: 430)
        .scaleEffect(appeared ? 1 : 0.96)
        .opacity(appeared ? 1 : 0)
        .onAppear {
            model.refreshHelperState()
            withAnimation(.spring(response: 0.32, dampingFraction: 0.86)) {
                appeared = true
            }
        }
    }
}

// MARK: - 短信

struct SMSView: View {
    @EnvironmentObject var model: AppModel
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                Image(systemName: "message.badge.filled.fill")
                    .font(.system(size: 28))
                    .foregroundStyle(.tint)
                VStack(alignment: .leading, spacing: 2) {
                    Text("短信验证").font(.title3.bold())
                    Text(model.smsSent
                         ? "已发送至 \(model.maskedPhone.isEmpty ? "账号绑定手机" : model.maskedPhone)"
                         : "正在发送验证码…")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }

            if model.smsSent {
                ZStack(alignment: .leading) {
                    TextField("", text: $model.smsCode)
                        .textFieldStyle(.plain)
                        .font(.system(size: 20, design: .monospaced))
                        .focused($focused)
                        .onSubmit { model.submitSMS() }
                    if model.smsCode.isEmpty {
                        Text("验证码")
                            .font(.body)
                            .foregroundStyle(.secondary.opacity(0.65))
                            .allowsHitTesting(false)
                    }
                }
                .padding(.horizontal, 12)
                .frame(height: 40)
                .background(Color(nsColor: .textBackgroundColor),
                            in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.08))
                )

                HStack {
                    Button(model.smsCountdown > 0
                           ? "重新发送 (\(model.smsCountdown)s)"
                           : "重新发送") {
                        model.resendSMS()
                    }
                    .disabled(model.busy || model.smsCountdown > 0)

                    Spacer()

                    Button(model.busy ? "验证中…" : "确认并连接") {
                        model.submitSMS()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.busy || model.smsCode.isEmpty)
                    .keyboardShortcut(.defaultAction)
                }
            } else {
                HStack(spacing: 10) {
                    if model.busy {
                        ProgressView().controlSize(.small)
                        Text("网关正在向账号绑定手机发送短信…")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    } else {
                        Button("重新发送验证码") { model.sendSMS() }
                            .buttonStyle(.borderedProminent)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            if !model.smsError.isEmpty {
                Text(model.smsError)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                Spacer()
                Button("取消") { model.cancelSMS() }
            }
        }
        .padding(24)
        .frame(width: 430)
        .interactiveDismissDisabled(true)
        .onAppear {
            if model.smsSent { focused = true }
        }
        .onChange(of: model.smsSent) { sent in
            if sent { focused = true }
        }
    }
}

// MARK: - 错误日志

struct LogView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                Text("出错了").font(.title3.bold())
                Spacer()
                Button {
                    dismiss()
                } label: {
                    Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }

            Text(model.errorMessage)
                .font(.callout)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)

            ScrollViewReader { proxy in
                ScrollView {
                    Text(model.logText.isEmpty ? "（暂无日志）" : model.logText)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .id("log-bottom")
                }
                .frame(height: 260)
                .onAppear { proxy.scrollTo("log-bottom", anchor: .bottom) }
                .onChange(of: model.logText) { _ in
                    proxy.scrollTo("log-bottom", anchor: .bottom)
                }
            }
            .padding(10)
            .background(Color(nsColor: .textBackgroundColor))
            .clipShape(RoundedRectangle(cornerRadius: 8))

            HStack {
                Button("打开日志文件") {
                    NSWorkspace.shared.open(URL(fileURLWithPath: UserEnv.defaultLogPath))
                }
                Spacer()
                Button("关闭") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(22)
        .frame(width: 640)
    }
}
