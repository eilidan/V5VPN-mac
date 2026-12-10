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
                .frame(minWidth: 760, minHeight: 620)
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
        // 常驻菜单栏，不占程序坞。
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
        // 退出 App 时一并停掉守护进程（无需管理员密码）。
        TunnelControl.requestStop()
    }
}

struct MenuBarMenu: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Group {
            if model.connected {
                Text("已连接 · \(model.vip)")
            } else if model.busy {
                Text(model.message)
            } else {
                Text("未连接")
            }
        }
        Divider()
        if model.connected {
            Button("断开连接") { model.disconnect() }
        } else {
            Button("连接内网") { model.connect() }
                .disabled(model.busy || !model.profileExists || model.needSMS)
        }
        Button("打开主窗口") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }
        Divider()
        Button("退出 V5VPN") { model.quit() }
    }
}

final class AppModel: ObservableObject {
    static let shared = AppModel()

    @Published var vip = ""
    @Published var host = PortalConstants.defaultHost
    @Published var port = "\(PortalConstants.defaultPort)"
    @Published var username = PortalConstants.defaultUsername
    @Published var password = ""
    @Published var smsCode = ""
    @Published var needSMS = false
    @Published var smsSent = false
    @Published var smsError = ""
    @Published var smsCountdown = 0
    @Published var maskedPhone = ""
    @Published var smsTimeout = 60
    @Published var busy = false
    @Published var message = "未登录"
    @Published var profileSummary = ""
    @Published var logText = ""
    @Published var connected = false
    @Published var profileExists = false

    private var client: PortalClient?
    private var challenge: SMSChallenge?
    private var smsDeadline: Date?
    private var timer: Timer?
    private let profileURL = ProfileStore.defaultProfileURL

    func start() {
        guard timer == nil else { return }
        profileExists = FileManager.default.fileExists(atPath: profileURL.path)
        if profileExists { loadSummary() }
        // 网关/账号不写死在代码里：优先从上次登录保存的 profile 回填。
        if let p = try? ProfileStore.load() {
            if host.isEmpty { host = p.portalHost }
            if username.isEmpty { username = p.username }
            if p.portalPort > 0 { port = "\(p.portalPort)" }
        }
        // 钥匙串回填放到后台：重新构建后 ad-hoc 签名会变，系统可能弹一次授权框；
        // 同步读取会把主线程卡住，导致窗口一直不显示。
        if password.isEmpty {
            let keyUser = username
            let keyHost = host
            let keyPort = Int(port) ?? PortalConstants.defaultPort
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                guard let saved = Keychain.load(user: keyUser, host: keyHost, port: keyPort),
                      !saved.isEmpty else { return }
                DispatchQueue.main.async {
                    guard let self, self.password.isEmpty else { return }
                    self.password = saved
                }
            }
        }
        if ProcessInfo.processInfo.environment["V5VPN_DEBUG_SMS"] == "1" {
            needSMS = true
            smsSent = false
        }
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { [weak self] _ in
            self?.refresh()
        }
    }

    deinit { timer?.invalidate() }

    private func loadSummary() {
        guard let p = try? ProfileStore.load() else { return }
        DispatchQueue.main.async {
            self.profileSummary = "\(p.username)  ·  网关 \(p.ikeEndpoint)  ·  VIP \(p.vip)  ·  \(p.routes.count) 条路由  ·  \(p.addrRuleNames.count) 个策略名"
        }
    }

    func login(interactivePassword: Bool = false) {
        guard !busy else { return }
        var pwd = password
        if pwd.isEmpty,
           let saved = Keychain.load(user: username, host: host,
                                     port: Int(port) ?? PortalConstants.defaultPort) {
            pwd = saved
            password = saved
        }
        guard !pwd.isEmpty else {
            message = "请输入密码（或先在钥匙串中保存一次）"
            return
        }
        busy = true
        message = "正在请求门户认证（最多 25 秒）..."
        let host = self.host
        let port = Int(self.port) ?? PortalConstants.defaultPort
        let user = self.username
        DispatchQueue.global().async {
            do {
                let c = PortalClient(host: host, port: port, timeout: 25, verbose: true)
                self.client = c
                let r = try c.loginPassword(username: user, password: pwd)
                if r.code == PortalConstants.codeNeedSMS {
                    DispatchQueue.main.async {
                        self.needSMS = true
                        self.smsSent = false
                        self.smsError = ""
                        self.smsCountdown = 0
                        self.maskedPhone = ""
                        self.busy = false
                        self.message = "口令已通过，需要短信二次认证"
                        self.appendLog("口令已通过，网关要求短信二次认证")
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
                    self.message = "登录失败: \(error)"
                    self.appendLog("登录失败: \(error)")
                }
            }
        }
    }

    func submitSMS() {
        guard let c = client, !smsCode.isEmpty, !busy else { return }
        busy = true
        smsError = ""
        message = "正在校验验证码..."
        let code = smsCode
        DispatchQueue.global().async {
            do {
                try c.verifySMS(code)
                try self.finishLogin(c, user: self.username,
                                     password: self.password,
                                     host: self.host,
                                     port: Int(self.port) ?? PortalConstants.defaultPort)
            } catch {
                DispatchQueue.main.async {
                    self.busy = false
                    self.smsError = "\(error)"
                    self.message = "验证失败"
                    self.appendLog("验证失败: \(error)")
                }
            }
        }
    }

    func sendSMSCode() {
        guard let c = client, !busy else { return }
        busy = true
        smsError = ""
        message = "正在请求网关发送短信..."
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
                    self.message = "验证码已发送至 \(ch.maskedPhone.isEmpty ? "账号绑定手机" : ch.maskedPhone)"
                    self.appendLog("短信已发送至 \(ch.maskedPhone)，有效期 \(ch.timeout)s")
                }
            } catch {
                DispatchQueue.main.async {
                    self.busy = false
                    self.smsError = "\(error)"
                    self.message = "发送短信失败"
                }
            }
        }
    }

    func resendSMS() {
        if smsCountdown > 0 { return }
        sendSMSCode()
    }

    private func finishLogin(_ c: PortalClient, user: String, password: String,
                             host: String, port: Int) throws {
        let xml = try c.fetchIntegration()
        let profile = try IntegrationXML.parse(data: xml, portalHost: host,
                                               portalPort: port, username: user)
        try ProfileStore.save(profile)
        _ = Keychain.save(password: password, user: user, host: host, port: port)
        DispatchQueue.main.async {
            self.busy = false
            self.needSMS = false
            self.smsSent = false
            self.smsError = ""
            self.smsCountdown = 0
            self.smsDeadline = nil
            // 不要清空密码：否则登录按钮会因为 password.isEmpty 立刻变灰，
            // 用户无法再次登录/刷新会话（密码已保存在钥匙串，SecureField 只显示圆点）。
            self.smsCode = ""
            self.profileExists = true
            self.message = "登录成功，配置已保存"
            self.profileSummary = "\(profile.username)  ·  网关 \(profile.ikeEndpoint)  ·  VIP \(profile.vip)  ·  \(profile.routes.count) 条路由  ·  \(profile.addrRuleNames.count) 个策略名"
            self.appendLog("登录成功：VIP \(profile.vip)，\(profile.routes.count) 条路由")
        }
    }

    // MARK: - tunnel

    func connect() {
        guard profileExists else { message = "请先登录并获取配置"; return }
        busy = true
        message = "正在请求管理员权限并启动隧道..."
        let cli = cliPath()
        let profile = profileURL.path
        let script = """
        #!/bin/sh
        '\(cli)' up --daemon --profile '\(profile)'
        """
        DispatchQueue.global().async {
            do {
                _ = try self.runAsAdmin(script)
                DispatchQueue.main.async {
                    self.busy = false
                    self.message = "隧道启动中，请查看日志"
                }
            } catch {
                DispatchQueue.main.async {
                    self.busy = false
                    self.message = "启动失败: \(error)"
                }
            }
        }
    }

    func disconnect() {
        busy = true
        message = "正在停止隧道..."
        let cli = cliPath()
        DispatchQueue.global().async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: cli)
            p.arguments = ["down"]
            let pipe = Pipe()
            p.standardOutput = pipe
            p.standardError = pipe
            do {
                try p.run()
                p.waitUntilExit()
                let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(),
                                 encoding: .utf8) ?? ""
                DispatchQueue.main.async {
                    self.busy = false
                    self.message = out.contains("已停止") || out.contains("不存在")
                        ? "已断开" : (out.isEmpty ? "已发送停止命令" : out.trimmingCharacters(in: .whitespacesAndNewlines))
                }
            } catch {
                DispatchQueue.main.async {
                    self.busy = false
                    self.message = "停止失败: \(error)"
                }
            }
        }
    }

    func quit() {
        TunnelControl.requestStop()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
            NSApp.terminate(nil)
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
                          userInfo: [NSLocalizedDescriptionKey: errText.isEmpty ? "管理员授权被取消" : errText])
        }
        return String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
    }

    // MARK: - status

    func refresh() {
        let status = VPNStatus.read()
        let alive = status.map { s -> Bool in
            if kill(s.pid, 0) == 0 { return true }
            return errno == EPERM
        } ?? false
        let nowConnected = alive && status?.state == "connected"
        let reconnecting = alive && status?.state == "connecting"
        if nowConnected != connected {
            DispatchQueue.main.async { self.connected = nowConnected }
        }
        if let s = status, alive {
            DispatchQueue.main.async {
                self.vip = s.vip
                self.message = reconnecting
                    ? "断线重连中 · \(s.vip)"
                    : "已连接 · \(s.vip) · \(s.routes) 条路由"
            }
        } else if !busy && !needSMS {
            DispatchQueue.main.async {
                self.vip = ""
                if self.message.hasPrefix("已连接") { self.message = "未连接" }
            }
        }
        if needSMS, let deadline = smsDeadline {
            let remaining = max(0, Int(deadline.timeIntervalSinceNow.rounded(.up)))
            if remaining != smsCountdown { smsCountdown = remaining }
        }
        readLog()
    }

    private func readLog() {
        let path = UserEnv.defaultLogPath
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return }
        let tail = text.count > 8000 ? String(text.suffix(8000)) : text
        DispatchQueue.main.async { self.logText = tail }
    }

    private func appendLog(_ s: String) {
        logText += s + "\n"
    }
}

struct ContentView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                header
                Divider()
                loginSection
                Divider()
                tunnelSection
                Divider()
                logSection
            }
            .padding(22)
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .sheet(isPresented: $model.needSMS) {
            SMSView().environmentObject(model)
        }
    }

    private var header: some View {
        HStack(spacing: 12) {
            Image(nsImage: NSApp.applicationIconImage)
                .resizable()
                .frame(width: 44, height: 44)
            VStack(alignment: .leading, spacing: 2) {
                Text("V5VPN").font(.largeTitle.bold())
                Text(model.message).font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            Circle()
                .fill(model.connected ? Color.green : Color.secondary.opacity(0.35))
                .frame(width: 12, height: 12)
            Text(model.connected ? "已连接" : "未连接")
                .font(.callout.weight(.medium))
        }
    }

    private var loginSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("门户登录").font(.headline)
            HStack {
                TextField("网关 IP", text: $model.host).frame(width: 180)
                TextField("端口", text: $model.port).frame(width: 80)
                TextField("用户名", text: $model.username).frame(width: 160)
            }
            HStack {
                SecureField("密码", text: $model.password).frame(width: 260)
                Button(model.busy ? "登录中..." : "登录并获取配置") {
                    model.login()
                }
                .disabled(model.busy || model.password.isEmpty)
                .keyboardShortcut(.defaultAction)
                if model.busy {
                    ProgressView().controlSize(.small)
                }
            }
            Text("认证接口通常 1 秒内返回；若超过 25 秒仍未响应，会显示超时错误。")
                .font(.caption).foregroundStyle(.secondary)
            Text("登录会向绑定手机发送短信验证码；配置保存后再次连接无需短信。")
                .font(.caption).foregroundStyle(.secondary)
            if model.profileExists && !model.profileSummary.isEmpty {
                Text(model.profileSummary).font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private var tunnelSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("内网隧道").font(.headline)
            HStack(spacing: 12) {
                Button(model.connected ? "重新连接" : "连接内网") { model.connect() }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.busy || !model.profileExists || model.needSMS)
                Button("断开") { model.disconnect() }
                    .disabled(model.busy || !model.connected)
                Button("打开日志") {
                    NSWorkspace.shared.open(URL(fileURLWithPath: UserEnv.defaultLogPath))
                }
            }
            Text("连接需要管理员授权（创建 utun、写入路由和 DNS）。")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private var logSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("运行日志").font(.headline)
                Spacer()
                Text(UserEnv.defaultLogPath).font(.caption2).foregroundStyle(.tertiary)
            }
            ScrollView {
                Text(model.logText.isEmpty ? "（暂无日志）" : model.logText)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(height: 190)
            .padding(8)
            .background(Color(nsColor: .textBackgroundColor))
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }
    }
}

struct SMSView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Image(systemName: "message.badge.filled.fill")
                    .font(.system(size: 28))
                    .foregroundStyle(.tint)
                VStack(alignment: .leading, spacing: 2) {
                    Text("短信二次认证").font(.title2.bold())
                    Text("口令已通过，网关要求验证码").font(.callout).foregroundStyle(.secondary)
                }
            }

            Text("手机号由账号在网关侧绑定，本软件不收集、也不能指定手机号。点击下方按钮后，网关会向绑定号码发送短信，响应只返回掩码号码。")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            if model.smsSent {
                Text("已发送至 \(model.maskedPhone.isEmpty ? "账号绑定手机" : model.maskedPhone)")
                    .font(.headline)
                Text("\(model.smsCountdown) 秒后可重新发送")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: 10) {
                if model.smsSent {
                    TextField("输入短信验证码", text: $model.smsCode)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 190)
                    Button("确定") { model.submitSMS() }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.busy || model.smsCode.isEmpty)
                    Button(model.smsCountdown > 0 ? "重新发送 (\(model.smsCountdown)s)" : "重新发送") {
                        model.resendSMS()
                    }
                    .disabled(model.busy || model.smsCountdown > 0)
                } else {
                    Button("发送验证码到账号绑定手机") { model.sendSMSCode() }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.busy)
                }
            }

            if !model.smsError.isEmpty {
                Text(model.smsError)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                if model.busy { ProgressView().controlSize(.small) }
                Spacer()
                Button("取消") { model.needSMS = false }
            }
        }
        .padding(24)
        .frame(width: 520)
    }
}
