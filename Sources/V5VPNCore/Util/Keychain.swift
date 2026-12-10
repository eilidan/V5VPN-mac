import Foundation
import Security

public enum Keychain {
    public static let service = "com.v5vpn.portal"

    public static func account(user: String, host: String, port: Int) -> String {
        "\(user)@\(host):\(port)"
    }

    @discardableResult
    public static func save(password: String, user: String, host: String, port: Int) -> Bool {
        let acct = account(user: user, host: host, port: port)
        let data = Data(password.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: acct,
        ]
        let attrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock,
        ]
        let status = SecItemUpdate(query as CFDictionary, attrs as CFDictionary)
        if status == errSecSuccess { return true }
        if status == errSecItemNotFound {
            var add = query
            add.merge(attrs) { $1 }
            return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
        }
        return false
    }

    public static func load(user: String, host: String, port: Int) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account(user: user, host: host, port: port),
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data,
              let s = String(data: data, encoding: .utf8) else { return nil }
        return s
    }

    @discardableResult
    public static func delete(user: String, host: String, port: Int) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account(user: user, host: host, port: port),
        ]
        return SecItemDelete(query as CFDictionary) == errSecSuccess
    }
}

public enum Log {
    private static let lock = NSLock()
    public static var verbose = false
    public static var path: String = UserEnv.defaultLogPath

    public static func line(_ message: String) {
        let ts = timestamp()
        let text = "[\(ts)] \(message)"
        lock.lock()
        FileHandle.standardError.write(Data((text + "\n").utf8))
        if let handle = FileHandle(forWritingAtPath: path) {
            handle.seekToEndOfFile()
            handle.write(Data((text + "\n").utf8))
            try? handle.close()
        } else {
            FileManager.default.createFile(atPath: path, contents: Data((text + "\n").utf8),
                                           attributes: [.posixPermissions: 0o644])
        }
        lock.unlock()
    }

    public static func debug(_ message: String) {
        if verbose { line(message) }
    }

    private static func timestamp() -> String {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
        return f.string(from: Date())
    }
}

public struct VPNStatus: Codable {
    public var pid: Int32
    public var state: String
    public var startedAt: Int
    public var vip: String
    public var server: String
    public var routes: Int
    public var message: String

    public init(pid: Int32, state: String, startedAt: Int, vip: String,
                server: String, routes: Int, message: String) {
        self.pid = pid
        self.state = state
        self.startedAt = startedAt
        self.vip = vip
        self.server = server
        self.routes = routes
        self.message = message
    }

    public func write() {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? enc.encode(self) {
            try? data.write(to: URL(fileURLWithPath: UserEnv.statusPath), options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o644],
                                                   ofItemAtPath: UserEnv.statusPath)
        }
        try? String(pid).write(toFile: UserEnv.pidPath, atomically: true, encoding: .utf8)
    }

    public static func read() -> VPNStatus? {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: UserEnv.statusPath)) else {
            return nil
        }
        return try? JSONDecoder().decode(VPNStatus.self, from: data)
    }

    public static func clear() {
        try? FileManager.default.removeItem(atPath: UserEnv.statusPath)
        try? FileManager.default.removeItem(atPath: UserEnv.pidPath)
    }
}
