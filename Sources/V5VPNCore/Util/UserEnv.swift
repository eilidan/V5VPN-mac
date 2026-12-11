import Foundation

public enum UserEnv {
    /// The account that invoked `sudo`, if any.  This keeps `sudo v5vpn up`
    /// reading the same profile that the user wrote with `v5vpn login`.
    public static var invokingUser: String {
        let env = ProcessInfo.processInfo.environment
        if let u = env["SUDO_USER"], !u.isEmpty, u != "root" { return u }
        return env["USER"] ?? NSUserName()
    }

    public static var homeDirectory: URL {
        if let home = NSHomeDirectoryForUser(invokingUser), !home.isEmpty {
            return URL(fileURLWithPath: home, isDirectory: true)
        }
        return FileManager.default.homeDirectoryForCurrentUser
    }

    public static var isRoot: Bool { geteuid() == 0 }

    public static var consoleUID: uid_t {
        var st = stat()
        return stat("/dev/console", &st) == 0 ? st.st_uid : 0
    }

    public static var statusPath: String { "/tmp/v5vpn.status.json" }
    public static var pidPath: String { "/tmp/v5vpn.pid" }
    public static var defaultLogPath: String {
        if let env = ProcessInfo.processInfo.environment["V5VPN_LOG"], !env.isEmpty {
            return env
        }
        return "/tmp/v5vpn.log"
    }
}

/// 用户态停止通道：GUI/普通用户写一个 0600 的停止文件，root 守护进程轮询它，
/// 这样断开连接不再需要管理员密码。
public enum TunnelControl {
    public static var stopPath: String { "/tmp/v5vpn.stop" }

    public static func requestStop() {
        let path = stopPath
        try? Data("stop\n".utf8).write(to: URL(fileURLWithPath: path))
        try? FileManager.default.setAttributes([.posixPermissions: 0o600],
                                               ofItemAtPath: path)
    }

    public static func clearStop() {
        try? FileManager.default.removeItem(atPath: stopPath)
    }

    /// 只接受“控制台登录用户”写的停止文件，避免其他本地账号随意断开。
    public static func stopRequested() -> Bool {
        var st = stat()
        guard stat(stopPath, &st) == 0 else { return false }
        var console = stat()
        let consoleUID: uid_t = stat("/dev/console", &console) == 0 ? console.st_uid : 0
        // 允许控制台用户；root（如卸载辅助工具时）也允许。
        if consoleUID != 0 && st.st_uid != consoleUID && st.st_uid != 0 {
            try? FileManager.default.removeItem(atPath: stopPath)
            return false
        }
        try? FileManager.default.removeItem(atPath: stopPath)
        return true
    }
}
