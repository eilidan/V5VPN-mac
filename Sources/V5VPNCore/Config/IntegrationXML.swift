import Foundation
import CommonCrypto

public enum ConfigError: Error, CustomStringConvertible {
    case message(String)

    public var description: String {
        switch self {
        case .message(let m): return m
        }
    }
}

public struct WebResource: Codable, Hashable, Identifiable {
    public var name: String
    public var url: String
    public var id: String { url }

    public init(name: String, url: String) {
        self.name = name
        self.url = url
    }
}

public struct Profile: Codable {
    public var portalHost: String
    public var portalPort: Int
    public var username: String
    public var sessionID: String
    public var ikeHost: String
    public var ikePort: Int
    public var serverID: String
    public var clientID: String
    public var psk: String
    public var vip: String
    public var vipMask: String
    public var routes: [String]
    public var dns: [String]
    public var tunnelNames: [String]
    public var addrRuleAddrs: [String]
    public var addrRuleNames: [String]
    public var ikeLifetime: Int
    public var espLifetime: Int
    public var sm1Magic: Bool
    public var createdAt: Int
    public var xmlSHA256: String
    /// 门户首页的快捷资源（WEB_RESOURCE / 带 http_url 的 TCPUDP_RESOURCE）
    public var webResources: [WebResource]?

    public var ikeEndpoint: String { "\(ikeHost):\(ikePort)" }
}

final class XMLNode {
    let name: String
    var attributes: [String: String]
    var children: [XMLNode] = []
    var text: String = ""

    init(name: String, attributes: [String: String]) {
        self.name = name
        self.attributes = attributes
    }

    func child(_ name: String) -> XMLNode? {
        children.first { $0.name.caseInsensitiveCompare(name) == .orderedSame }
    }

    func children(_ name: String) -> [XMLNode] {
        children.filter { $0.name.caseInsensitiveCompare(name) == .orderedSame }
    }

    /// Depth-first search for the first descendant with the given name.
    func firstDescendant(_ name: String) -> XMLNode? {
        for c in children {
            if c.name.caseInsensitiveCompare(name) == .orderedSame { return c }
            if let f = c.firstDescendant(name) { return f }
        }
        return nil
    }

    func allDescendants(_ name: String) -> [XMLNode] {
        var out: [XMLNode] = []
        for c in children {
            if c.name.caseInsensitiveCompare(name) == .orderedSame { out.append(c) }
            out.append(contentsOf: c.allDescendants(name))
        }
        return out
    }
}

final class XMLTreeBuilder: NSObject, XMLParserDelegate {
    var root: XMLNode?
    private var stack: [XMLNode] = []

    func parser(_ parser: XMLParser, didStartElement elementName: String,
                namespaceURI: String?, qualifiedName qName: String?,
                attributes attributeDict: [String: String] = [:]) {
        let node = XMLNode(name: elementName, attributes: attributeDict)
        if let parent = stack.last {
            parent.children.append(node)
        } else {
            root = node
        }
        stack.append(node)
    }

    func parser(_ parser: XMLParser, didEndElement elementName: String,
                namespaceURI: String?, qualifiedName qName: String?) {
        if !stack.isEmpty { stack.removeLast() }
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) {
        stack.last?.text += string
    }
}

public enum IntegrationXML {
    public static func parse(data: Data, portalHost: String, portalPort: Int,
                             username: String) throws -> Profile {
        guard let text = decode(data) else { throw ConfigError.message("无法解码 intergration.xml") }
        let cleaned = extractXML(text)
        guard cleaned.contains("<INTERGRATION_INFO") else {
            throw ConfigError.message("intergration.xml 内容不完整")
        }
        guard let bytes = cleaned.data(using: .utf8) else {
            throw ConfigError.message("intergration.xml 编码错误")
        }
        let builder = XMLTreeBuilder()
        let parser = XMLParser(data: bytes)
        parser.delegate = builder
        if !parser.parse() || builder.root == nil {
            return try parseFallback(cleaned, portalHost: portalHost,
                                     portalPort: portalPort, username: username)
        }
        let root = builder.root!

        let session = root.child("SESSION")
        let sessionID = session?.attributes["id"] ?? ""
        guard let nc = root.firstDescendant("NC_RESOURCE") else {
            throw ConfigError.message("intergration.xml 中没有 NC_RESOURCE（可能没有 IPsec 权限）")
        }
        guard let ike = nc.child("IKE") else {
            throw ConfigError.message("NC_RESOURCE 中没有 IKE 配置")
        }
        let server = ike.child("SERVER")
        let client = ike.child("CLIENT")
        let pskNode = ike.child("PSK")
        guard let serverIP = server?.attributes["ip"], !serverIP.isEmpty,
              let psk = pskNode?.attributes["key"], !psk.isEmpty else {
            throw ConfigError.message("IKE 配置缺少 SERVER 或 PSK")
        }
        let serverID = (server?.attributes["id"].flatMap { $0.isEmpty ? nil : $0 }) ?? serverIP
        let ikePort = Int(server?.attributes["port"] ?? "") ?? 1194
        let clientID: String = {
            if let id = client?.attributes["id"], !id.isEmpty { return id }
            return sessionID
        }()
        let ikeLifetime = lifetime(ike.child("ISAKMP-SA"), default: 68400)
        let espLifetime = lifetime(ike.child("IPSEC-SA"), default: 61200)

        guard let vipNode = nc.child("PRIVATE-IP"),
              let vip = vipNode.attributes["ip"] ?? vipNode.attributes["addr"], !vip.isEmpty else {
            throw ConfigError.message("缺少客户端虚拟 IP（PRIVATE-IP）")
        }
        let vipMask = vipNode.attributes["subnet"] ?? "255.255.255.255"

        var routes: [String] = []
        var tunnelNames: [String] = []
        var groupNames: [String] = []
        var sm1 = false

        for tun in nc.children("TUNNEL") {
            if (tun.attributes["status"] ?? "1") == "0" { continue }
            let family = tun.attributes["family"] ?? "4"
            if family != "4" && !family.isEmpty { continue }
            let name = tun.attributes["tunnel-name"] ?? ""
            if !name.isEmpty { tunnelNames.append(name) }
            guard let ext = tun.child("EXTENSIONS") else { continue }
            if (ext.child("SM1-MAGIC")?.attributes["magic"] ?? "0") == "1" { sm1 = true }

            var tunRoutes: [String] = []
            for r in ext.child("SECURED-ROUTE")?.children("ROUTE") ?? [] {
                if excluded(r) { continue }
                if let a = r.attributes["addr"], !a.isEmpty { tunRoutes.append(a) }
            }
            var groupRoutes: [String] = []
            for r in ext.child("SECURED-ROUTES")?.children("ROUTE") ?? [] {
                if excluded(r) { continue }
                if let a = r.attributes["addr"], !a.isEmpty { groupRoutes.append(a) }
            }
            let all = tunRoutes + groupRoutes
            routes.append(contentsOf: all)
            if !groupRoutes.isEmpty && !name.isEmpty {
                groupNames.append(name)
            }
        }

        routes = unique(routes.map { IPv4.network($0) })
        groupNames = unique(groupNames)
        tunnelNames = unique(tunnelNames)

        var dns: [String] = []
        if let dnsNode = root.firstDescendant("DOMAIN_HOST") {
            let raw = dnsNode.attributes["dnssrv"] ?? ""
            dns = raw.split(whereSeparator: { $0 == ";" || $0 == "," || $0 == " " })
                .map(String.init)
                .filter { isIPv4($0) }
        }

        var allWeb: [(WebResource, Bool)] = []
        if let list = root.firstDescendant("RESOURCE_LIST") {
            for node in list.children {
                if (node.attributes["status"] ?? "1") == "0" { continue }
                let display = (node.attributes["display"] ?? "1") != "0"
                let name = (node.attributes["name"] ?? "").trimmingCharacters(in: .whitespaces)
                var url: String?
                if node.name.caseInsensitiveCompare("WEB_RESOURCE") == .orderedSame {
                    url = webURL(protocolName: node.attributes["protocol"] ?? "http",
                                 addr: node.attributes["addr"] ?? "",
                                 port: node.attributes["port"] ?? "",
                                 path: decodeBase64(node.attributes["uri"] ?? ""))
                } else if node.name.caseInsensitiveCompare("TCPUDP_RESOURCE") == .orderedSame {
                    let raw = decodeBase64(node.attributes["http_url"] ?? "")
                    if raw.hasPrefix("http://") || raw.hasPrefix("https://") {
                        url = raw
                    } else if let ip = firstResourceIP(node),
                              let proto = node.attributes["protocol"],
                              proto == "http" || proto == "https",
                              let port = node.attributes["port"]?.split(separator: ";").first,
                              Int(port) != nil {
                        url = "\(proto)://\(ip):\(port)"
                    }
                }
                guard let u = url, !u.isEmpty, !name.isEmpty else { continue }
                if allWeb.contains(where: { $0.0.url == u }) { continue }
                allWeb.append((WebResource(name: name, url: u), display))
            }
        }
        var webResources = allWeb.filter { $0.1 }.map { $0.0 }
        if webResources.isEmpty { webResources = allWeb.map { $0.0 } }

        let profile = Profile(
            portalHost: portalHost,
            portalPort: portalPort,
            username: username,
            sessionID: sessionID,
            ikeHost: portalHost,
            ikePort: ikePort,
            serverID: serverID,
            clientID: clientID,
            psk: psk,
            vip: vip,
            vipMask: vipMask,
            routes: routes,
            dns: dns,
            tunnelNames: tunnelNames,
            addrRuleAddrs: routes,
            addrRuleNames: groupNames,
            ikeLifetime: ikeLifetime,
            espLifetime: espLifetime,
            sm1Magic: sm1,
            createdAt: Int(Date().timeIntervalSince1970),
            xmlSHA256: SHA256.hash(cleaned),
            webResources: webResources
        )
        try validate(profile)
        return profile
    }

    private static func decode(_ data: Data) -> String? {
        if let s = String(data: data, encoding: .utf8) { return s }
        let gb = CFStringConvertEncodingToNSStringEncoding(CFStringEncoding(CFStringEncodings.GB_18030_2000.rawValue))
        return String(data: data, encoding: String.Encoding(rawValue: gb))
    }

    private static func decodeBase64(_ s: String) -> String {
        guard !s.isEmpty, let d = Data(base64Encoded: s) else { return "" }
        return String(data: d, encoding: .utf8) ?? ""
    }

    private static func webURL(protocolName: String, addr: String, port: String,
                               path: String) -> String? {
        guard !addr.isEmpty else { return nil }
        let proto = (protocolName == "https") ? "https" : "http"
        let defaultPort = (proto == "https") ? "443" : "80"
        let raw = port.split(separator: ";").first.map(String.init) ?? defaultPort
        let p = raw.split(separator: "-").first.map(String.init) ?? defaultPort
        let host = (p == defaultPort) ? addr : "\(addr):\(p)"
        let suffix = path.isEmpty ? "/" : path
        return "\(proto)://\(host)\(suffix.hasPrefix("/") ? suffix : "/" + suffix)"
    }

    private static func firstResourceIP(_ node: XMLNode) -> String? {
        guard let ip = node.children("TCPUDP_IP").first?.attributes["addr"] else { return nil }
        let first = ip.split(separator: "-").first.map(String.init) ?? ip
        return isIPv4(first) ? first : nil
    }

    // MARK: - tolerant fallback for redacted/legacy XML

    private static func regexMatches(_ pattern: String, _ text: String) -> [NSTextCheckingResult] {
        guard let re = try? NSRegularExpression(pattern: pattern,
                                                options: [.caseInsensitive, .dotMatchesLineSeparators]) else {
            return []
        }
        return re.matches(in: text, range: NSRange(text.startIndex..., in: text))
    }

    private static func group(_ m: NSTextCheckingResult, _ idx: Int, _ text: String) -> String? {
        guard idx < m.numberOfRanges, let r = Range(m.range(at: idx), in: text) else { return nil }
        return String(text[r])
    }

    private static func firstMatch(_ pattern: String, _ text: String) -> (String, String)? {
        guard let m = regexMatches(pattern, text).first,
              let head = group(m, 1, text) else { return nil }
        let body = m.numberOfRanges > 2 ? (group(m, 2, text) ?? "") : ""
        return (head, body)
    }

    private static func attributes(_ tag: String) -> [String: String] {
        let pattern = "([A-Za-z_][A-Za-z0-9_\\-]*)\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)')"
        guard let re = try? NSRegularExpression(pattern: pattern) else { return [:] }
        let ns = tag as NSString
        var out: [String: String] = [:]
        for m in re.matches(in: tag, range: NSRange(location: 0, length: ns.length)) {
            guard m.numberOfRanges >= 4 else { continue }
            let key = ns.substring(with: m.range(at: 1))
            let dq = m.range(at: 2)
            let sq = m.range(at: 3)
            if dq.location != NSNotFound { out[key] = ns.substring(with: dq) }
            else if sq.location != NSNotFound { out[key] = ns.substring(with: sq) }
        }
        return out
    }

    private static func parseFallback(_ text: String, portalHost: String,
                                      portalPort: Int, username: String) throws -> Profile {
        guard let sessionTag = firstMatch("<SESSION\\b([^>]*)>", text)?.0 else {
            throw ConfigError.message("intergration.xml 解析失败，且找不到 SESSION")
        }
        let sessionAttrs = attributes(sessionTag)
        let sessionID = sessionAttrs["id"] ?? ""
        guard let serverTag = firstMatch("<SERVER\\b([^>]*)>", text)?.0 else {
            throw ConfigError.message("找不到 SERVER 配置")
        }
        let serverAttrs = attributes(serverTag)
        let serverIP = serverAttrs["ip"] ?? ""
        let serverID = (serverAttrs["id"].flatMap { $0.isEmpty ? nil : $0 }) ?? serverIP
        let ikePort = Int(serverAttrs["port"] ?? "") ?? 1194
        let psk = firstMatch("<PSK\\b([^>]*)>", text).map { attributes($0.0)["key"] ?? "" } ?? ""
        let clientID = firstMatch("<CLIENT\\b([^>]*)>", text)
            .map { attributes($0.0)["id"] ?? "" } ?? sessionID
        let vipAttrs = firstMatch("<PRIVATE-IP\\b([^>]*)>", text).map { attributes($0.0) } ?? [:]
        let vip = vipAttrs["ip"] ?? vipAttrs["addr"] ?? ""
        let vipMask = vipAttrs["subnet"] ?? "255.255.255.255"

        func lifetime(_ tag: String, _ def: Int) -> Int {
            guard let block = firstMatch("<\(tag)>(.*?)</\(tag)>", text)?.1 else { return def }
            if let m = regexMatches("life-time\\s*=\\s*[\"'](\\d+)", block).first,
               let s = group(m, 1, block), let n = Int(s) { return n }
            return def
        }
        let ikeLifetime = lifetime("ISAKMP-SA", 68400)
        let espLifetime = lifetime("IPSEC-SA", 61200)

        var routes: [String] = []
        var tunnelNames: [String] = []
        var groupNames: [String] = []
        var sm1 = false

        for m in regexMatches("<TUNNEL\\b([^>]*)>(.*?)</TUNNEL>", text) {
            guard let head = group(m, 1, text), let body = group(m, 2, text) else { continue }
            let attrs = attributes(head)
            if (attrs["status"] ?? "1") == "0" { continue }
            let family = attrs["family"] ?? "4"
            if family != "4" && !family.isEmpty { continue }
            let name = attrs["tunnel-name"] ?? ""
            if !name.isEmpty { tunnelNames.append(name) }
            if (attributes(firstMatch("<SM1-MAGIC\\b([^>]*)>", body)?.0 ?? "")["magic"] ?? "0") == "1" {
                sm1 = true
            }
            var tunRoutes: [String] = []
            for rm in regexMatches("<ROUTE\\b([^>]*)/?>", body) {
                guard let rt = group(rm, 1, body) else { continue }
                let ra = attributes(rt)
                let ex = (ra["exclude"] ?? "").lowercased()
                if !["", "0", "false", "no"].contains(ex) { continue }
                if let a = ra["addr"], !a.isEmpty { tunRoutes.append(a) }
            }
            routes.append(contentsOf: tunRoutes)
            var groupRoutes: [String] = []
            for gm in regexMatches("<SECURED-ROUTES\\b[^>]*>(.*?)</SECURED-ROUTES>", body) {
                guard let gb = group(gm, 1, body) else { continue }
                for rm in regexMatches("<ROUTE\\b([^>]*)/?>", gb) {
                    guard let rt = group(rm, 1, gb) else { continue }
                    let ra = attributes(rt)
                    let ex = (ra["exclude"] ?? "").lowercased()
                    if !["", "0", "false", "no"].contains(ex) { continue }
                    if let a = ra["addr"], !a.isEmpty { groupRoutes.append(a) }
                }
            }
            if !groupRoutes.isEmpty && !name.isEmpty { groupNames.append(name) }
        }

        var dns: [String] = []
        if let d = firstMatch("<DOMAIN_HOST\\b([^>]*)>", text) {
            let raw = attributes(d.0)["dnssrv"] ?? ""
            dns = raw.split(whereSeparator: { $0 == ";" || $0 == "," || $0 == " " })
                .map(String.init).filter { isIPv4($0) }
        }

        let profile = Profile(
            portalHost: portalHost, portalPort: portalPort, username: username,
            sessionID: sessionID, ikeHost: portalHost, ikePort: ikePort,
            serverID: serverID, clientID: clientID, psk: psk, vip: vip, vipMask: vipMask,
            routes: unique(routes.map { IPv4.network($0) }),
            dns: dns,
            tunnelNames: unique(tunnelNames),
            addrRuleAddrs: unique(routes.map { IPv4.network($0) }),
            addrRuleNames: unique(groupNames),
            ikeLifetime: ikeLifetime, espLifetime: espLifetime, sm1Magic: sm1,
            createdAt: Int(Date().timeIntervalSince1970), xmlSHA256: SHA256.hash(text)
        )
        try validate(profile)
        return profile
    }

    private static func extractXML(_ text: String) -> String {
        var s = text
        if let r = s.range(of: "<?xml") {
            s = String(s[r.lowerBound...])
        } else if let r = s.range(of: "<INTERGRATION_INFO") {
            s = String(s[r.lowerBound...])
        }
        if let end = s.range(of: "</INTERGRATION_INFO>") {
            s = String(s[..<end.upperBound])
        }
        return s.trimmingCharacters(in: .whitespacesAndNewlines.union(CharacterSet(charactersIn: "\u{FEFF}\u{3002}\0")))
    }

    private static func lifetime(_ node: XMLNode?, default def: Int) -> Int {
        guard let node else { return def }
        for t in node.allDescendants("TRANSFORM") {
            if let v = t.attributes["life-time"], let n = Int(v) { return n }
        }
        return def
    }

    private static func excluded(_ node: XMLNode) -> Bool {
        let v = (node.attributes["exclude"] ?? "").trimmingCharacters(in: .whitespaces).lowercased()
        return !["", "0", "false", "no"].contains(v)
    }

    private static func unique(_ values: [String]) -> [String] {
        var seen = Set<String>()
        var out: [String] = []
        for v in values where !seen.contains(v) {
            seen.insert(v)
            out.append(v)
        }
        return out
    }

    private static func isIPv4(_ s: String) -> Bool {
        let parts = s.split(separator: ".")
        return parts.count == 4 && parts.allSatisfy { Int($0).map { $0 >= 0 && $0 <= 255 } ?? false }
    }

    private static func validate(_ p: Profile) throws {
        if p.sessionID.isEmpty { throw ConfigError.message("缺少 SESSION id") }
        if p.clientID.isEmpty { throw ConfigError.message("缺少客户端 IKE 身份") }
        if p.psk.isEmpty { throw ConfigError.message("缺少 PSK") }
        if p.vip.isEmpty { throw ConfigError.message("缺少客户端虚拟 IP") }
        if p.serverID.isEmpty { throw ConfigError.message("缺少服务端 IKE 身份") }
        if p.sm1Magic { throw ConfigError.message("该账号使用国密（SM1），当前版本不支持") }
    }
}

public enum ProfileStore {
    public static var stateDirectory: URL {
        UserEnv.homeDirectory
            .appendingPathComponent("Library/Application Support/V5VPN", isDirectory: true)
    }

    public static var defaultProfileURL: URL {
        stateDirectory.appendingPathComponent("profile.json")
    }

    public static var logDirectory: URL {
        UserEnv.homeDirectory
            .appendingPathComponent("Library/Logs/V5VPN", isDirectory: true)
    }

    public static func save(_ profile: Profile, to url: URL? = nil) throws {
        let target = url ?? defaultProfileURL
        let dir = target.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try enc.encode(profile)
        try data.write(to: target, options: [.atomic])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: target.path)
    }

    public static func load(from url: URL? = nil) throws -> Profile {
        let target = url ?? defaultProfileURL
        guard FileManager.default.fileExists(atPath: target.path) else {
            throw ConfigError.message("找不到配置 \(target.path)，请先运行 v5vpn login")
        }
        let data = try Data(contentsOf: target)
        return try JSONDecoder().decode(Profile.self, from: data)
    }
}

public enum SHA256 {
    public static func hash(_ string: String) -> String {
        hash(Data(string.utf8))
    }

    public static func hash(_ data: Data) -> String {
        // CryptoKit isn't available on all SDKs in CLI builds; use CommonCrypto.
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes { ptr in
            _ = CC_SHA256(ptr.baseAddress, CC_LONG(data.count), &digest)
        }
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
