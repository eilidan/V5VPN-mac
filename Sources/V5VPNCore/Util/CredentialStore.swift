import Foundation

/// 门户密码的本地存储（不使用钥匙串）。
///
/// 目的：避免每次启动都触发 macOS 钥匙串授权（要求输入电脑密码）。
/// 文件与 profile.json 同目录，权限 0600；只有在登录页勾选“记住密码”时才会写入。
public struct SavedCredential: Codable {
    public var username: String
    public var host: String
    public var port: Int
    public var password: String

    public init(username: String, host: String, port: Int, password: String) {
        self.username = username
        self.host = host
        self.port = port
        self.password = password
    }
}

public enum CredentialStore {
    public static var url: URL {
        ProfileStore.stateDirectory.appendingPathComponent("credentials.json")
    }

    public static func load() -> SavedCredential? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(SavedCredential.self, from: data)
    }

    /// 只返回与当前网关/账号匹配的密码。
    public static func password(user: String, host: String, port: Int) -> String? {
        guard let c = load(), c.username == user, c.host == host, c.port == port else {
            return nil
        }
        return c.password.isEmpty ? nil : c.password
    }

    @discardableResult
    public static func save(username: String, host: String, port: Int,
                            password: String) -> Bool {
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let cred = SavedCredential(username: username, host: host, port: port,
                                   password: password)
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? enc.encode(cred) else { return false }
        do {
            try data.write(to: url, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600],
                                                  ofItemAtPath: url.path)
            return true
        } catch {
            return false
        }
    }

    public static func clear() {
        try? FileManager.default.removeItem(at: url)
    }
}
