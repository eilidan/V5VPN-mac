import Foundation
import WebKit
import AppKit

/// Portal login performed inside a WKWebView.
///
/// The V5VPN gateway's auth endpoint tarpits non-browser TLS fingerprints
/// (macOS curl/OpenSSL).  Safari and the Windows client (Schannel) are allowed.
/// WKWebView uses WebKit's network stack, so the request looks like Safari to
/// the gateway.  We run the *client-mode* login body (`browser=0`) inside the
/// page so the resulting session is authorized for the custom IKE/ADDRULE
/// tunnel, not just the web portal.
public final class WebPortalLogin: NSObject, WKNavigationDelegate {
    public enum WebLoginError: Error, CustomStringConvertible {
        case load(String)
        case js(String)
        case http(Int, String)
        case result(code: Int, message: String)

        public var description: String {
            switch self {
            case .load(let m): return "门户页面加载失败: \(m)"
            case .js(let m): return "门户脚本执行失败: \(m)"
            case .http(let c, let b): return "HTTP \(c): \(b)"
            case .result(let c, let m):
                return "\(m) (code=0x\(String(c & 0xFFFF_FFFF, radix: 16)))"
            }
        }
    }

    private let host: String
    private let port: Int
    private let strictTLS: Bool
    private var webView: WKWebView?
    private var window: NSWindow?
    private var loadCompletion: ((Result<Void, Error>) -> Void)?

    public init(host: String = PortalConstants.defaultHost,
                port: Int = PortalConstants.defaultPort,
                strictTLS: Bool = false) {
        self.host = host
        self.port = port
        self.strictTLS = strictTLS
        super.init()
    }

    private var baseURL: URL { URL(string: "https://\(host):\(port)")! }

    // MARK: - lifecycle

    public func start(completion: @escaping (Result<Void, Error>) -> Void) {
        loadCompletion = completion
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        let wv = WKWebView(frame: NSRect(x: 0, y: 0, width: 2, height: 2),
                           configuration: config)
        wv.customUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15"
        wv.navigationDelegate = self
        // Keep the web view in a hidden window; some WebKit networking paths
        // behave more reliably with an attached window.
        let win = NSWindow(contentRect: NSRect(x: -2000, y: -2000, width: 2, height: 2),
                           styleMask: [.borderless],
                           backing: .buffered,
                           defer: false)
        win.contentView = wv
        win.alphaValue = 0
        win.isOpaque = false
        win.ignoresMouseEvents = true
        win.orderFront(nil)
        print("[web] window shown")
        self.webView = wv
        self.window = win
        var req = URLRequest(url: baseURL.appendingPathComponent("vpn/theme/auth_home.html"))
        req.timeoutInterval = 20
        print("[web] loading", req.url?.absoluteString ?? "nil")
        wv.load(req)
    }

    public func close() {
        webView?.stopLoading()
        webView?.navigationDelegate = nil
        window?.orderOut(nil)
        window = nil
        webView = nil
    }

    public func webView(_ webView: WKWebView,
                        didReceive challenge: URLAuthenticationChallenge,
                        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if !strictTLS,
           challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let trust = challenge.protectionSpace.serverTrust {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }

    public func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        print("[web] didFinish", webView.url?.absoluteString ?? "nil")
        let cb = loadCompletion
        loadCompletion = nil
        cb?(.success(()))
    }

    public func webView(_ webView: WKWebView,
                        didFailProvisionalNavigation navigation: WKNavigation!,
                        withError error: Error) {
        let cb = loadCompletion
        loadCompletion = nil
        print("[web] load failed", error.localizedDescription)
        cb?(.failure(WebLoginError.load(error.localizedDescription)))
    }

    public func webView(_ webView: WKWebView, didFail navigation: WKNavigation!,
                        withError error: Error) {
        let cb = loadCompletion
        loadCompletion = nil
        print("[web] load failed", error.localizedDescription)
        cb?(.failure(WebLoginError.load(error.localizedDescription)))
    }

    // MARK: - JS bridge

    private struct JSHTTP: Decodable {
        let status: Int
        let body: String
    }

    private func callJS(_ body: String, arguments: [String: Any] = [:],
                        completion: @escaping (Result<String, Error>) -> Void) {
        guard let wv = webView else {
            completion(.failure(WebLoginError.js("WebView 未初始化")))
            return
        }
        wv.callAsyncJavaScript(body, arguments: arguments, in: nil, in: .page) { result in
            switch result {
            case .success(let value):
                if let s = value as? String {
                    completion(.success(s))
                } else if let d = value as? [String: Any],
                          let data = try? JSONSerialization.data(withJSONObject: d),
                          let s = String(data: data, encoding: .utf8) {
                    completion(.success(s))
                } else {
                    completion(.failure(WebLoginError.js("脚本返回了非字符串: \(value)")))
                }
            case .failure(let error):
                completion(.failure(WebLoginError.js(error.localizedDescription)))
            }
        }
    }

    private func decodeHTTP(_ s: String) throws -> JSHTTP {
        guard let d = s.data(using: .utf8) else {
            throw WebLoginError.js("响应解码失败")
        }
        return try JSONDecoder().decode(JSHTTP.self, from: d)
    }

    private func fetchJS(_ path: String, method: String = "GET", body: String? = nil) -> String {
        let bodyPart = body.map { "body: \($0)," } ?? ""
        return """
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 20000);
        try {
          const r = await fetch("\(path)", {
            method: "\(method)",
            headers: {
              "Accept": "application/xml, text/xml, */*",
              "X-Requested-With": "XMLHttpRequest",
              "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"
            },
            credentials: "include",
            signal: ctrl.signal,
            \(bodyPart)
          });
          return JSON.stringify({status: r.status, body: await r.text()});
        } catch (e) {
          return JSON.stringify({status: -1, body: String(e) + "|cookies=" + document.cookie + "|body=" + (typeof body !== "undefined" ? body : "")});
        } finally {
          clearTimeout(timer);
        }
        """
    }

    // MARK: - endpoints

    public enum LoginMode {
        case client
        case browser
    }

    public func loginPassword(username: String, password: String,
                              mode: LoginMode = .client,
                              completion: @escaping (Result<PortalResult, Error>) -> Void) {
        do {
            let u = try Crypto.portalEncrypt(username, key: PortalConstants.portalKey,
                                             iv: PortalConstants.portalIV)
            let p = try Crypto.portalEncrypt(password, key: PortalConstants.portalKey,
                                             iv: PortalConstants.portalIV)
            let body: String
            switch mode {
            case .client:
                body = """
                "username=" + encodeURIComponent(_u) +
                "&password=" + encodeURIComponent(_p) +
                "&browser=0&encode=2&verifycode="
                """
            case .browser:
                body = """
                (function(){
                  const m = document.cookie.match(/(?:^|; )VSG_CSRFTOKEN=([^;]+)/);
                  const csrf = m ? decodeURIComponent(m[1]) : "";
                  document.cookie = "VSG_LANGUAGE=zh_CN; path=/";
                  return "username=" + encodeURIComponent(_u) +
                    "&password=" + encodeURIComponent(_p) +
                    "&csrftoken=" + encodeURIComponent(csrf) +
                    "&browser=1&encode=2&rmbpwd_browser=0&verifycode=";
                })()
                """
            }
            let js = """
            const _u = u, _p = p;
            const body = \(body);
            \(fetchJS("/vpn/user/auth/password", method: "POST", body: "body"))
            """
            callJS(js, arguments: ["u": u, "p": p]) { result in
                switch result {
                case .failure(let e):
                    completion(.failure(e))
                case .success(let raw):
                    do {
                        let http = try self.decodeHTTP(raw)
                        print("[web] password HTTP \(http.status) body=\(http.body.prefix(400))")
                        let pr = try PortalClient.parseResult(Data(http.body.utf8))
                        completion(.success(pr))
                    } catch {
                        print("[web] password parse error: \(error) raw=\(raw.prefix(400))")
                        completion(.failure(error))
                    }
                }
            }
        } catch {
            completion(.failure(error))
        }
    }

    public func sendSMS(completion: @escaping (Result<SMSChallenge, Error>) -> Void) {
        let js = fetchJS("/vpn/user/auth/send_smc", method: "GET")
        callJS(js) { result in
            switch result {
            case .failure(let e): completion(.failure(e))
            case .success(let raw):
                do {
                    let http = try self.decodeHTTP(raw)
                    let pr = try PortalClient.parseResult(Data(http.body.utf8))
                    guard pr.isOK else {
                        throw WebLoginError.result(code: pr.code,
                                                   message: pr.message.isEmpty ? "发送短信失败" : pr.message)
                    }
                    completion(.success(SMSChallenge(
                        timeout: Int(pr.attributes["smc_timeout"] ?? "") ?? 60,
                        maskedPhone: pr.attributes["sendto_phonenumber"] ?? "",
                        ticketName: pr.attributes["smc_ticket_name"] ?? "VSG_SMC_Ticket"
                    )))
                } catch {
                    completion(.failure(error))
                }
            }
        }
    }

    public func verifySMS(_ code: String, completion: @escaping (Result<Void, Error>) -> Void) {
        let js = fetchJS("/vpn/user/auth/smc", method: "POST",
                         body: "\"smc=\" + encodeURIComponent(code)")
        callJS(js, arguments: ["code": code]) { result in
            switch result {
            case .failure(let e): completion(.failure(e))
            case .success(let raw):
                do {
                    let http = try self.decodeHTTP(raw)
                    let pr = try PortalClient.parseResult(Data(http.body.utf8))
                    guard pr.isOK else {
                        let msg: String
                        switch pr.code {
                        case PortalConstants.codeBadSMS: msg = "短信验证码错误或已过期"
                        case PortalConstants.codeSMSSessionExpired: msg = "二次认证会话已失效，请重新获取验证码"
                        default: msg = pr.message.isEmpty ? "短信认证失败" : pr.message
                        }
                        throw WebLoginError.result(code: pr.code, message: msg)
                    }
                    completion(.success(()))
                } catch {
                    completion(.failure(error))
                }
            }
        }
    }

    public func fetchIntegration(completion: @escaping (Result<Data, Error>) -> Void) {
        let js = fetchJS("/vpn/user/portal/intergration.xml?version=2.0", method: "GET")
        callJS(js) { result in
            switch result {
            case .failure(let e): completion(.failure(e))
            case .success(let raw):
                do {
                    let http = try self.decodeHTTP(raw)
                    let data = Data(http.body.utf8)
                    let text = http.body.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard text.hasPrefix("<"), text.contains("<INTERGRATION_INFO") else {
                        throw WebLoginError.result(code: -1,
                                                   message: "登录会话无效，无法获取 intergration.xml")
                    }
                    completion(.success(data))
                } catch {
                    completion(.failure(error))
                }
            }
        }
    }
}
