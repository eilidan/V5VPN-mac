import Foundation
import CommonCrypto
import Security

public struct SMSChallenge {
    public let timeout: Int
    public let maskedPhone: String
    public let ticketName: String
}

public struct PortalResult {
    public let code: Int
    public let message: String
    public let attributes: [String: String]

    public var isOK: Bool { code == 0 }
}

public enum PortalError: Error, CustomStringConvertible {
    case message(String)
    case http(Int, String)
    case timeout(String)
    case result(code: Int, message: String)
    case tls(String)

    public var description: String {
        switch self {
        case .message(let m): return m
        case .http(let code, let body): return "HTTP \(code): \(body)"
        case .timeout(let m): return m
        case .result(let code, let message):
            return "\(message) (code=0x\(String(code & 0xFFFF_FFFF, radix: 16)))"
        case .tls(let m): return m
        }
    }
}

public enum PortalConstants {
    // 默认留空：首次使用时在界面/命令行填写网关与账号，之后从 profile 或钥匙串恢复。
    public static let defaultHost = ""
    public static let defaultPort = 8899
    public static let defaultUsername = ""
    public static let portalKey = Data("1234567890abcdef".utf8)
    public static let portalIV = Data("abcdef1234567890".utf8)

    public static let codeNeedSMS = 0x8
    public static let codeBadSMS = 0x80000008
    public static let codeSMSSessionExpired = 0x8000001A
    public static let codeNeedVerifyCode = 0x80000012
}

/// Thin wrapper around the system curl binary.
///
/// The portal is a libcurl client (SecController.dll uses curl_request.cpp).
/// On macOS the system curl negotiates this appliance's TLS/HTTP quirks
/// correctly, while URLSession's auth POST stalls on some gateway builds.
/// Request bodies and cookies are kept in 0600 temp files, not argv.
final class CurlHTTP {
    let baseURL: String
    let timeout: TimeInterval
    let insecure: Bool
    let verbose: Bool

    private let dir: URL
    private let cookieFile: URL
    private let bodyFile: URL
    private let outFile: URL

    init(host: String, port: Int, timeout: TimeInterval, insecure: Bool, verbose: Bool) {
        self.baseURL = "https://\(host):\(port)"
        self.timeout = timeout
        self.insecure = insecure
        self.verbose = verbose
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("v5vpn-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        self.dir = tmp
        self.cookieFile = tmp.appendingPathComponent("cookies.txt")
        self.bodyFile = tmp.appendingPathComponent("body.bin")
        self.outFile = tmp.appendingPathComponent("out.bin")
        // The Windows client identifies itself as a client (not a browser) in
        // the Cookie header.  Seed the jar before the first request.
        let seed = """
        # Netscape HTTP Cookie File
        \(host)\tFALSE\t/\tFALSE\t0\tLOGIN_MODE\tCLIENT_WINDOWS
        \(host)\tFALSE\t/\tFALSE\t0\tVSG_LANGUAGE\tzh_CN
        """
        FileManager.default.createFile(atPath: cookieFile.path,
                                       contents: Data(seed.utf8),
                                       attributes: [.posixPermissions: 0o600])
    }

    deinit {
        try? FileManager.default.removeItem(at: dir)
    }

    func cookie(named name: String) -> String? {
        guard let text = try? String(contentsOf: cookieFile, encoding: .utf8) else { return nil }
        for line in text.split(separator: "\n") where !line.hasPrefix("#") {
            let parts = line.split(separator: "\t", omittingEmptySubsequences: false)
            if parts.count >= 7, parts[5] == name { return String(parts[6]) }
        }
        return nil
    }

    private func formEncode(_ s: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
    }

    func request(_ path: String, method: String = "GET",
                 fields: [(String, String)]? = nil,
                 rawKeys: Set<String> = []) throws -> (Int, Data) {
        let url = baseURL + path
        var args: [String] = ["-sS", "--http1.1", "-b", cookieFile.path, "-c", cookieFile.path,
                              "--connect-timeout", "\(Int(timeout))", "-m", "\(Int(timeout))",
                              "-H", "User-Agent: XAgent",
                              "-H", "Accept: */*",
                              "-H", "from: sag-portal",
                              "-o", outFile.path, "-w", "%{http_code}"]
        if insecure { args.insert("-k", at: 0) }

        if let fields {
            let body = fields.map { key, value -> String in
                // The gateway expects raw Base64 for username/password; '+' must
                // NOT become %2B, otherwise the server decrypts garbage and
                // stalls the request.
                let encoded = rawKeys.contains(key) ? value : formEncode(value)
                return "\(formEncode(key))=\(encoded)"
            }.joined(separator: "&")
            try? body.data(using: .utf8)?.write(to: bodyFile)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600],
                                                    ofItemAtPath: bodyFile.path)
            args += ["-H", "Content-Type: application/x-www-form-urlencoded",
                     "--data-binary", "@\(bodyFile.path)"]
        } else if method == "POST" {
            args += ["-X", "POST", "-H", "Content-Length: 0"]
        }
        args.append(url)

        if verbose {
            Log.line("[portal] \(method) \(url)\(fields.map { " (\($0.count) fields)" } ?? "")")
        }

        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        p.arguments = args
        let out = Pipe()
        let err = Pipe()
        p.standardOutput = out
        p.standardError = err
        do {
            try p.run()
        } catch {
            throw PortalError.message("无法启动 curl: \(error.localizedDescription)")
        }
        // curl has -m, but add a hard watchdog so a stuck subprocess can never
        // leave the UI in "登录中" forever.
        let deadline = Date().addingTimeInterval(timeout + 5)
        while p.isRunning && Date() < deadline {
            usleep(50_000)
        }
        if p.isRunning {
            p.terminate()
            p.waitUntilExit()
            throw PortalError.timeout("门户认证请求超时（\(Int(timeout)) 秒无响应）")
        }
        let statusText = String(data: out.fileHandleForReading.readDataToEndOfFile(),
                                encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let errText = String(data: err.fileHandleForReading.readDataToEndOfFile(),
                             encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        if p.terminationStatus == 28 {
            throw PortalError.timeout("门户认证请求超时（\(Int(timeout)) 秒）。网关静态页面可访问，但认证接口没有响应；请检查网络/账号状态后重试。")
        }
        if p.terminationStatus == 35 || p.terminationStatus == 60 || p.terminationStatus == 77 {
            throw PortalError.tls("TLS 握手/证书校验失败: \(errText)")
        }
        if p.terminationStatus != 0 && statusText.isEmpty {
            throw PortalError.message("curl 失败(\(p.terminationStatus)): \(errText)")
        }
        let code = Int(statusText) ?? 0
        let body = (try? Data(contentsOf: outFile)) ?? Data()
        if verbose { Log.line("[portal] HTTP \(code) \(body.count) bytes") }
        if code == 0 {
            throw PortalError.message("门户没有返回 HTTP 状态: \(errText)")
        }
        return (code, body)
    }
}

public final class PortalClient {
    public let host: String
    public let port: Int
    public let timeout: TimeInterval
    public let strictTLS: Bool
    public let verbose: Bool

    private let http: CurlHTTP
    public private(set) var sessionID: String?

    public init(host: String = PortalConstants.defaultHost,
                port: Int = PortalConstants.defaultPort,
                timeout: TimeInterval = 60,
                strictTLS: Bool = false,
                verbose: Bool = false) {
        self.host = host
        self.port = port
        self.timeout = timeout
        self.strictTLS = strictTLS
        self.verbose = verbose
        self.http = CurlHTTP(host: host, port: port, timeout: timeout,
                             insecure: !strictTLS, verbose: verbose)
    }

    private func log(_ items: Any...) {
        if verbose {
            Log.line("[portal] " + items.map { String(describing: $0) }.joined(separator: " "))
        }
    }

    // MARK: - XML result parsing

    private static func parseCode(_ text: String) -> Int? {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.lowercased().hasPrefix("0x") {
            return Int(t.dropFirst(2), radix: 16)
        }
        return Int(t)
    }

    private static func parseAttributes(_ tag: String) -> [String: String] {
        var result: [String: String] = [:]
        let pattern = "([A-Za-z_][A-Za-z0-9_\\-]*)\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)')"
        guard let re = try? NSRegularExpression(pattern: pattern) else { return result }
        let ns = tag as NSString
        for m in re.matches(in: tag, range: NSRange(location: 0, length: ns.length)) {
            guard m.numberOfRanges >= 4 else { continue }
            let key = ns.substring(with: m.range(at: 1))
            let dq = m.range(at: 2)
            let sq = m.range(at: 3)
            if dq.location != NSNotFound {
                result[key] = ns.substring(with: dq)
            } else if sq.location != NSNotFound {
                result[key] = ns.substring(with: sq)
            }
        }
        return result
    }

    public static func parseResult(_ data: Data) throws -> PortalResult {
        let text = String(data: data, encoding: .utf8)
            ?? String(data: data, encoding: .isoLatin1)
            ?? ""
        guard let start = text.range(of: "<RESULT", options: .caseInsensitive),
              let end = text[start.lowerBound...].firstIndex(of: ">") else {
            if let r = text.range(of: "var errcode = \""),
               let e = text[r.upperBound...].firstIndex(of: "\"") {
                let code = parseCode(String(text[r.upperBound..<e])) ?? -1
                throw PortalError.result(code: code, message: "门户返回错误页面")
            }
            throw PortalError.message("门户返回了无法识别的内容")
        }
        var attrs = parseAttributes(String(text[start.lowerBound..<end]))
        if attrs["code"] == nil,
           let r = text.range(of: "<code>", options: .caseInsensitive),
           let e = text.range(of: "</code>", options: .caseInsensitive, range: r.upperBound..<text.endIndex) {
            attrs["code"] = String(text[r.upperBound..<e.lowerBound])
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if attrs["msg"] == nil,
           let r = text.range(of: "<msg>", options: .caseInsensitive),
           let e = text.range(of: "</msg>", options: .caseInsensitive, range: r.upperBound..<text.endIndex) {
            attrs["msg"] = String(text[r.upperBound..<e.lowerBound])
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let code = parseCode(attrs["code"] ?? "0") ?? -1
        return PortalResult(code: code, message: attrs["msg"] ?? "", attributes: attrs)
    }

    // MARK: - Endpoints

    @discardableResult
    public func getVersion() throws -> String {
        let (_, data) = try http.request("/vpn/version.xml")
        return String(data: data, encoding: .utf8) ?? ""
    }

    public func getGlobalConfig() throws -> [String: Any] {
        let (_, data) = try http.request("/vpn/common/globalconfig.json")
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
    }

    public func probe() throws -> String {
        let version = try getVersion()
        _ = try? getGlobalConfig()
        _ = try? http.request("/vpn/theme/auth_home.html")
        return version.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public func loginPassword(username: String, password: String) throws -> PortalResult {
        // Prime the web page so cookiecheck / VSG_CSRFTOKEN exist, then use the
        // client-mode body (browser=0).  Base64 values are sent raw.
        _ = try? http.request("/vpn/theme/auth_home.html")
        let csrf = http.cookie(named: "VSG_CSRFTOKEN") ?? ""
        let u = try Crypto.portalEncrypt(username, key: PortalConstants.portalKey,
                                         iv: PortalConstants.portalIV)
        let p = try Crypto.portalEncrypt(password, key: PortalConstants.portalKey,
                                         iv: PortalConstants.portalIV)
        // Match the Windows client's body exactly: no browser/csrftoken
        // fields.  Sending browser=... makes the gateway issue a web session,
        // which its IKE service rejects with INVALID_ID_INFORMATION.
        _ = csrf
        let (code, data) = try http.request("/vpn/user/auth/password", method: "POST", fields: [
            ("username", u), ("password", p),
            ("encode", "2"), ("verifycode", ""),
        ], rawKeys: ["username", "password"])
        if code == 301 || code == 302 {
            // The Windows client treats a login redirect as success and then
            // relies on the session cookie for intergration.xml.
            return PortalResult(code: 0, message: "redirect", attributes: [:])
        }
        if code >= 400 {
            throw PortalError.http(code, String(data: data, encoding: .utf8)?.prefix(200).description ?? "")
        }
        return try Self.parseResult(data)
    }

    public func sendSMS() throws -> SMSChallenge {
        let (_, data) = try http.request("/vpn/user/auth/send_smc")
        let result = try Self.parseResult(data)
        guard result.isOK else {
            throw PortalError.result(code: result.code,
                                     message: result.message.isEmpty ? "发送短信失败" : result.message)
        }
        return SMSChallenge(timeout: Int(result.attributes["smc_timeout"] ?? "") ?? 60,
                            maskedPhone: result.attributes["sendto_phonenumber"] ?? "",
                            ticketName: result.attributes["smc_ticket_name"] ?? "VSG_SMC_Ticket")
    }

    public func verifySMS(_ code: String) throws {
        let (_, data) = try http.request("/vpn/user/auth/smc", method: "POST",
                                         fields: [("smc", code)])
        let result = try Self.parseResult(data)
        guard result.isOK else {
            switch result.code {
            case PortalConstants.codeBadSMS:
                throw PortalError.result(code: result.code, message: "短信验证码错误或已过期")
            case PortalConstants.codeSMSSessionExpired:
                throw PortalError.result(code: result.code, message: "二次认证会话已失效，请重新获取验证码")
            default:
                throw PortalError.result(code: result.code,
                                         message: result.message.isEmpty ? "短信认证失败" : result.message)
            }
        }
    }

    public func fetchIntegration() throws -> Data {
        let (_, data) = try http.request("/vpn/user/portal/intergration.xml?version=2.0")
        guard let text = String(data: data, encoding: .utf8) else {
            throw PortalError.message("intergration.xml 返回了无法解码的内容")
        }
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard t.hasPrefix("<"), t.contains("<INTERGRATION_INFO") else {
            throw PortalError.message("登录会话无效，无法获取 intergration.xml")
        }
        return data
    }

    public func logout() {
        _ = try? http.request("/vpn/user/logout", method: "POST", fields: [])
    }

    // MARK: - Orchestration

    public func login(username: String, password: String,
                      smsCode: String? = nil,
                      askSMS: ((SMSChallenge) throws -> String)? = nil) throws -> Data {
        _ = try? getVersion()
        _ = try? getGlobalConfig()
        let r = try loginPassword(username: username, password: password)
        log("password result", r.code, r.message)

        if r.code == PortalConstants.codeNeedSMS {
            let ch = try sendSMS()
            log("SMS sent to", ch.maskedPhone, "timeout", ch.timeout)
            let code: String
            if let smsCode {
                code = smsCode
            } else if let askSMS {
                code = try askSMS(ch)
            } else {
                throw PortalError.message("需要短信验证码，但当前不是交互式运行（请使用 --sms-code）")
            }
            try verifySMS(code)
        } else if !r.isOK {
            if r.code == PortalConstants.codeNeedVerifyCode {
                throw PortalError.result(code: r.code,
                                         message: "服务端要求图形验证码，暂不支持；请先在浏览器完成一次登录")
            }
            throw PortalError.result(code: r.code,
                                     message: r.message.isEmpty ? "口令认证失败" : r.message)
        }

        let data = try fetchIntegration()
        if let m = try? NSRegularExpression(pattern: "<SESSION\\b[^>]*\\bid\\s*=\\s*[\"']([^\"']+)",
                                            options: [.caseInsensitive])
            .firstMatch(in: String(data: data, encoding: .utf8) ?? "",
                        range: NSRange(location: 0, length: (String(data: data, encoding: .utf8) ?? "").utf16.count)) {
            let s = String(data: data, encoding: .utf8) ?? ""
            if let r = Range(m.range(at: 1), in: s) { sessionID = String(s[r]) }
        }
        return data
    }
}
