import Foundation
import Darwin
import CUtun

public enum UTunError: Error, CustomStringConvertible {
    case system(String)
    case ioctl(String, Int32)

    public var description: String {
        switch self {
        case .system(let m): return m
        case .ioctl(let what, let code): return "\(what) 失败 (errno \(code): \(String(cString: strerror(code))))"
        }
    }
}

/// macOS utun (layer-3) device, created through the com.apple.network.utun
/// kernel control.  No third-party kext or Network Extension entitlement is
/// required; the process must run as root.
public final class UTun {
    public let fd: Int32
    public let name: String

    public init() throws {
        var buf = [CChar](repeating: 0, count: 64)
        let fd = buf.withUnsafeMutableBufferPointer { bp -> Int32 in
            v5vpn_open_utun(bp.baseAddress, Int32(bp.count))
        }
        guard fd >= 0 else {
            throw UTunError.system("创建 utun 失败: \(String(cString: strerror(errno)))")
        }
        self.fd = fd
        self.name = String(cString: buf)
    }

    deinit { close(fd) }

    /// Read one raw IPv4 packet.  utun prepends a 4-byte address-family word.
    public func readPacket() -> Data? {
        var buf = [UInt8](repeating: 0, count: 65536)
        let n = buf.withUnsafeMutableBytes { raw -> Int in
            guard let base = raw.baseAddress else { return -1 }
            return read(fd, base, raw.count)
        }
        guard n > 4 else { return nil }
        let family = (UInt32(buf[0]) << 24) | (UInt32(buf[1]) << 16) |
                     (UInt32(buf[2]) << 8) | UInt32(buf[3])
        guard family == 2 else { return Data(buf[4..<n]) }
        return Data(buf[4..<n])
    }

    public func writePacket(_ packet: Data) -> Bool {
        var out = Data()
        out.appendUInt32BE(2)                       // AF_INET
        out.append(packet)
        let rc = out.withUnsafeBytes { raw -> Int in
            guard let base = raw.baseAddress else { return -1 }
            return write(fd, base, out.count)
        }
        return rc == out.count
    }
}

public enum Shell {
    @discardableResult
    public static func run(_ executable: String, _ args: [String],
                           timeout: TimeInterval = 15) -> (Int32, String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: executable)
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        do {
            try p.run()
        } catch {
            return (-1, error.localizedDescription)
        }
        let deadline = Date().addingTimeInterval(timeout)
        while p.isRunning && Date() < deadline {
            usleep(20_000)
        }
        if p.isRunning {
            p.terminate()
            return (-2, "命令超时: \(executable) \(args.joined(separator: " "))")
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        let out = String(data: data, encoding: .utf8) ?? ""
        return (p.terminationStatus, out.trimmingCharacters(in: .whitespacesAndNewlines))
    }
}

public final class RouteManager {
    public let tunName: String
    public let ikeHost: String
    public let dnsServers: [String]
    public let log: (String) -> Void

    private var addedRoutes: [String] = []
    private var dnsService: String?
    private var originalDNS: [String] = []
    private var gatewayAdded = false

    public init(tunName: String, ikeHost: String, dnsServers: [String],
                log: @escaping (String) -> Void) {
        self.tunName = tunName
        self.ikeHost = ikeHost
        self.dnsServers = dnsServers
        self.log = log
    }

    public func configureInterface(vip: String, mtu: Int = 1280) throws {
        let (rc, out) = Shell.run("/sbin/ifconfig", [
            tunName, "inet", vip, vip, "netmask", "255.255.255.255",
            "mtu", String(mtu), "up",
        ])
        if rc != 0 {
            throw ConfigError.message("配置 \(tunName) 失败: \(out)")
        }
        log("接口 \(tunName) 已配置 \(vip)/32, MTU \(mtu)")
    }

    public func installRoutes(_ routes: [String]) {
        guard !routes.isEmpty else { return }
        let (_, defOut) = Shell.run("/sbin/route", ["-n", "get", "default"])
        let gateway = value(in: defOut, key: "gateway:")
        let iface = value(in: defOut, key: "interface:")

        // Keep the gateway itself outside the tunnel to avoid a routing loop.
        if let gateway, !gateway.isEmpty, gateway != "0.0.0.0" {
            let (rc, _) = Shell.run("/sbin/route", ["-n", "add", "-host", ikeHost, gateway])
            gatewayAdded = (rc == 0)
        } else if let iface, !iface.isEmpty {
            let (rc, _) = Shell.run("/sbin/route", ["-n", "add", "-host", ikeHost, "-interface", iface])
            gatewayAdded = (rc == 0)
        }

        for r in routes {
            let parts = r.split(separator: "/")
            let host = parts.count == 2 && Int(parts[1]) == 32
            let kind = host ? "-host" : "-net"
            let target = host ? String(parts[0]) : r
            let (rc, out) = Shell.run("/sbin/route", ["-n", "add", kind, target, "-interface", tunName])
            if rc == 0 {
                addedRoutes.append(r)
            } else {
                // An existing route is not fatal; replace it once.
                _ = Shell.run("/sbin/route", ["-n", "delete", kind, target])
                let (rc2, out2) = Shell.run("/sbin/route", ["-n", "add", kind, target, "-interface", tunName])
                if rc2 == 0 {
                    addedRoutes.append(r)
                } else {
                    log("添加路由 \(r) 失败: \(out2.isEmpty ? out : out2)")
                }
            }
        }
        log("已添加 \(addedRoutes.count) 条内网路由")
    }

    public func setupDNS() {
        guard !dnsServers.isEmpty else { return }
        let (_, order) = Shell.run("/usr/sbin/networksetup", ["-listnetworkserviceorder"])
        let (_, defOut) = Shell.run("/sbin/route", ["-n", "get", "default"])
        guard let iface = value(in: defOut, key: "interface:") else { return }
        let services = Self.parseServices(order)
        guard let service = services.first(where: { $0.device == iface })?.name else {
            log("未找到默认网络服务，跳过 DNS 设置")
            return
        }
        dnsService = service
        let (_, current) = Shell.run("/usr/sbin/networksetup", ["-getdnsservers", service])
        if !current.lowercased().contains("there aren't any dns servers") {
            originalDNS = current.split(separator: "\n").map(String.init)
        }
        let (rc, out) = Shell.run("/usr/sbin/networksetup",
                                  ["-setdnsservers", service] + dnsServers)
        if rc == 0 {
            log("DNS(\(service)) -> \(dnsServers.joined(separator: ", "))")
        } else {
            log("设置 DNS 失败: \(out)")
        }
    }

    public func cleanup() {
        for r in addedRoutes.reversed() {
            let parts = r.split(separator: "/")
            let host = parts.count == 2 && Int(parts[1]) == 32
            let kind = host ? "-host" : "-net"
            let target = host ? String(parts[0]) : r
            _ = Shell.run("/sbin/route", ["-n", "delete", kind, target])
        }
        addedRoutes.removeAll()
        if gatewayAdded {
            _ = Shell.run("/sbin/route", ["-n", "delete", "-host", ikeHost])
            gatewayAdded = false
        }
        if let service = dnsService {
            let args = originalDNS.isEmpty
                ? ["-setdnsservers", service, "Empty"]
                : ["-setdnsservers", service] + originalDNS
            _ = Shell.run("/usr/sbin/networksetup", args)
            dnsService = nil
        }
    }

    private func value(in text: String, key: String) -> String? {
        for line in text.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix(key) {
                return t.dropFirst(key.count).trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }

    static func parseServices(_ text: String) -> [(name: String, device: String)] {
        var result: [(String, String)] = []
        let lines = text.split(separator: "\n").map(String.init)
        var pendingName: String?
        for line in lines {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.contains("Device:") {
                if let r = t.range(of: "Device:") {
                    let dev = t[r.upperBound...].trimmingCharacters(in: .whitespaces)
                        .trimmingCharacters(in: CharacterSet(charactersIn: ")"))
                    if let name = pendingName {
                        result.append((name, dev))
                    }
                }
                pendingName = nil
            } else if t.hasPrefix("("), let close = t.firstIndex(of: ")") {
                let name = t[t.index(after: close)...].trimmingCharacters(in: .whitespaces)
                if !name.isEmpty { pendingName = name }
            }
        }
        return result
    }
}
