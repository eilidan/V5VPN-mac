import Foundation

// 极小的 setuid-root 启动器：
// 只接受一个参数（调用者自己的 profile.json），校验所有权后以 root 启动
// `/Library/PrivilegedHelperTools/v5vpn up --daemon`，从而避免每次连接都弹管理员授权。
// 不暴露 CLI 的其他子命令，降低 setuid 的攻击面。

let cliPath = "/Library/PrivilegedHelperTools/v5vpn"

func fail(_ message: String, _ code: Int32) -> Never {
    FileHandle.standardError.write(Data(("v5vpn-helper: " + message + "\n").utf8))
    exit(code)
}

guard geteuid() == 0 else { fail("not running setuid root", 2) }

let args = CommandLine.arguments
guard args.count >= 2 else { fail("usage: v5vpn-helper <profile.json> [--verbose]", 3) }
let profile = args[1]
let verbose = args.contains("--verbose")
let realUID = getuid()

var st = stat()
guard stat(profile, &st) == 0 else { fail("profile not found", 4) }
let mode = st.st_mode
guard (mode & mode_t(S_IFMT)) == mode_t(S_IFREG) else { fail("profile is not a regular file", 5) }
guard st.st_uid == realUID else { fail("profile not owned by caller", 6) }
guard (mode & 0o022) == 0 else { fail("profile is writable by others", 7) }

var cliStat = stat()
guard stat(cliPath, &cliStat) == 0 else { fail("cli missing", 8) }
guard cliStat.st_uid == 0, (cliStat.st_mode & 0o022) == 0 else { fail("cli not trusted", 9) }

// 关键：把真实 uid 也切成 0。launchctl 用真实 uid 选择 domain；
// 如果 ruid 仍是登录用户，`launchctl submit` 会把任务提交到用户域，
// 守护进程就会以普通用户身份运行并被 root 检查拒绝（exit 2）。
guard setgid(0) == 0, setuid(0) == 0 else {
    fail("cannot switch to root", 10)
}

var argv = [cliPath, "up", "--daemon", "--profile", profile]
if verbose { argv.append("--verbose") }
var cargs: [UnsafeMutablePointer<CChar>?] = argv.map { strdup($0) }
cargs.append(nil)
defer { for p in cargs { if let p { free(p) } } }

var pid = pid_t()
let rc = cargs.withUnsafeBufferPointer { buf in
    posix_spawn(&pid, cliPath, nil, nil, buf.baseAddress, environ)
}
exit(rc == 0 ? 0 : 1)
