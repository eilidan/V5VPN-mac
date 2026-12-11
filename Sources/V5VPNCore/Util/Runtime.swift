import Foundation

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
        // 守护进程以 root 运行：把状态文件交给控制台用户，便于用户态 down/重连清理。
        if UserEnv.consoleUID != 0 {
            try? FileManager.default.setAttributes([.ownerAccountID: UserEnv.consoleUID],
                                                   ofItemAtPath: UserEnv.statusPath)
            try? FileManager.default.setAttributes([.ownerAccountID: UserEnv.consoleUID],
                                                   ofItemAtPath: UserEnv.pidPath)
        }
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
