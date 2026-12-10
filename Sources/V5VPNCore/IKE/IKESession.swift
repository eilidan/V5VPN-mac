import Foundation
import Darwin

public enum IKEError: Error, CustomStringConvertible {
    case socket(String)
    case timeout(String)
    case protocolError(String)
    case notify(String)
    case auth(String)

    public var description: String {
        switch self {
        case .socket(let m): return "socket: \(m)"
        case .timeout(let m): return "超时: \(m)"
        case .protocolError(let m): return "协议错误: \(m)"
        case .notify(let m): return "网关通知: \(m)"
        case .auth(let m): return "认证失败: \(m)"
        }
    }
}

public struct IKEPacket {
    public let raw: Data
    public let initiatorCookie: Data
    public let responderCookie: Data
    public let nextPayload: UInt8
    public let exchange: UInt8
    public let flags: UInt8
    public let messageID: UInt32
    public let declaredLength: Int
    public let payloads: [IKEEncoding.ParsedPayload]

    public init(data: Data) throws {
        guard data.count >= 28 else { throw IKEError.protocolError("IKE 报文长度不足") }
        raw = data
        initiatorCookie = data.slice(0, 8)
        responderCookie = data.slice(8, 8)
        nextPayload = data[data.startIndex + 16]
        exchange = data[data.startIndex + 18]
        flags = data[data.startIndex + 19]
        messageID = data.uint32BE(at: 20) ?? 0
        declaredLength = Int(data.uint32BE(at: 24) ?? 0)
        payloads = IKEEncoding.parse(data, firstPayload: nextPayload)
    }

    public func payload(_ type: PayloadType) -> IKEEncoding.ParsedPayload? {
        payloads.first { $0.type == type.rawValue }
    }

    public func payloads(_ type: PayloadType) -> [IKEEncoding.ParsedPayload] {
        payloads.filter { $0.type == type.rawValue }
    }
}

public final class UDPTransport {
    public let fd: Int32
    public let remoteHost: String
    public let remotePort: UInt16
    public let localAddress: String
    public let localPort: UInt16
    private let log: (String) -> Void

    private static func errnoMessage() -> String {
        String(cString: strerror(errno))
    }

    public init(host: String, port: UInt16, log: @escaping (String) -> Void) throws {
        self.remoteHost = host
        self.remotePort = port
        self.log = log
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw IKEError.socket(Self.errnoMessage()) }
        self.fd = fd

        // Windows 客户端把 IKE 套接字绑在本地 1194 端口（vpn.log 里
        // "from 0.0.0.0[1194]"）。某些网关实现会把会话和这个端口关联，
        // 这里允许通过 V5VPN_IKE_LOCAL_PORT 复现同样的绑定。
        if let s = ProcessInfo.processInfo.environment["V5VPN_IKE_LOCAL_PORT"],
           let localPort = UInt16(s), localPort > 0 {
            var localAddr = sockaddr_in()
            localAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            localAddr.sin_family = sa_family_t(AF_INET)
            localAddr.sin_port = localPort.bigEndian
            localAddr.sin_addr = in_addr(s_addr: 0)
            let brc = withUnsafePointer(to: &localAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if brc != 0 {
                let msg = Self.errnoMessage()
                close(fd)
                throw IKEError.socket("bind 本地端口 \(localPort): \(msg)")
            }
            log("[ike] 本地 UDP 端口绑定为 \(localPort)")
        }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        var ip = in_addr()
        guard host.withCString({ inet_pton(AF_INET, $0, &ip) }) == 1 else {
            close(fd)
            throw IKEError.socket("无效的网关 IPv4 地址 \(host)")
        }
        addr.sin_addr = ip

        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else {
            let msg = Self.errnoMessage()
            close(fd)
            throw IKEError.socket("connect \(host):\(port): \(msg)")
        }

        var local = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &local) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getsockname(fd, sa, &len)
            }
        }
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        var localIP = in_addr()
        localIP = local.sin_addr
        buf.withUnsafeMutableBufferPointer { bp in
            _ = inet_ntop(AF_INET, &localIP, bp.baseAddress, socklen_t(bp.count))
        }
        self.localAddress = String(cString: buf)
        self.localPort = UInt16(bigEndian: local.sin_port)

        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    }

    deinit { close(fd) }

    public func send(_ data: Data) throws {
        let rc = data.withUnsafeBytes { ptr -> Int in
            guard let base = ptr.baseAddress else { return -1 }
            return Darwin.send(fd, base, data.count, 0)
        }
        if rc < 0 {
            throw IKEError.socket("send: \(Self.errnoMessage())")
        }
    }

    public func receive(timeout: TimeInterval) throws -> Data? {
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let ms = Int32(max(0, min(timeout, 3600) * 1000))
        let r = poll(&pfd, 1, ms)
        if r == 0 { return nil }
        if r < 0 {
            if errno == EINTR { return nil }
            throw IKEError.socket("poll: \(Self.errnoMessage())")
        }
        var buf = [UInt8](repeating: 0, count: 65536)
        let n = buf.withUnsafeMutableBytes { raw -> Int in
            guard let base = raw.baseAddress else { return -1 }
            return recv(fd, base, raw.count, 0)
        }
        if n < 0 {
            if errno == EAGAIN || errno == EWOULDBLOCK { return nil }
            throw IKEError.socket("recv: \(Self.errnoMessage())")
        }
        return Data(buf.prefix(n))
    }
}

public struct IKEKeys {
    public let skeyid: Data
    public let skeyidD: Data
    public let skeyidA: Data
    public let skeyidE: Data
    public let encryptionKey: Data
}

public struct ESPKeys {
    public let outSPI: UInt32
    public let inSPI: UInt32
    public let outEncKey: Data
    public let outAuthKey: Data
    public let inEncKey: Data
    public let inAuthKey: Data
}

public final class IKESession {
    public let profile: Profile
    public let transport: UDPTransport
    public let log: (String) -> Void

    public private(set) var keys: IKEKeys?
    public private(set) var espKeys: ESPKeys?
    public private(set) var established = false

    private var initiatorCookie: Data
    private var responderCookie = Data(count: 8)
    private var dhKeyPair: DiffieHellman.KeyPair?
    private var dhPublicI = Data()
    private var nonceI = Data()
    private var nonceR = Data()
    private var saPayloadBody = Data()
    private var phase1IV = Data()
    private var lastBlockMM5 = Data()
    private var lastBlockMM6 = Data()
    private var qmNonceI = Data()
    private var lastBlockQM1 = Data()
    private var lastBlockQM2 = Data()

    private var logEnabled: Bool
    private let idProtocol: UInt8
    private let idPort: UInt16
    private let idNul: Bool

    public init(profile: Profile, verbose: Bool = false, log: @escaping (String) -> Void = { _ in }) throws {
        self.profile = profile
        self.logEnabled = verbose
        self.log = log
        let env = ProcessInfo.processInfo.environment
        self.idProtocol = UInt8(env["V5VPN_ID_PROTO"] ?? "") ?? 0
        self.idPort = UInt16(env["V5VPN_ID_PORT"] ?? "") ?? 0
        self.idNul = env["V5VPN_ID_NUL"] == "1"
        self.initiatorCookie = try Crypto.randomBytes(8)
        self.transport = try UDPTransport(host: profile.ikeHost,
                                          port: UInt16(profile.ikePort),
                                          log: log)
    }

    private func info(_ s: String) {
        log(s)
    }

    private func trace(_ s: String) {
        if logEnabled { log(s) }
    }

    // MARK: - Message assembly

    private func makePacket(nextPayload: UInt8, exchange: UInt8, flags: UInt8,
                            messageID: UInt32, body: Data) -> Data {
        var p = Data()
        p.append(initiatorCookie)
        p.append(responderCookie)
        p.append(nextPayload)
        p.append(0x10)                 // IKEv1
        p.append(exchange)
        p.append(flags)
        p.appendUInt32BE(messageID)
        p.appendUInt32BE(UInt32(28 + body.count))
        p.append(body)
        return p
    }

    private func sendPlain(_ packet: Data) throws {
        let noMarker = ProcessInfo.processInfo.environment["V5VPN_NO_MARKER"] == "1"
        if noMarker {
            try transport.send(packet)
        } else {
            var framed = Data([0, 0, 0, 0])
            framed.append(packet)
            try transport.send(framed)
        }
    }

    private func ikeData(from data: Data) -> Data? {
        // 仅凭 version 字节区分 IKE/ESP 误判率约 1/256；再校验头部 length 必须等于
        // 报文长度，ESP 报文几乎不可能同时满足，避免丢包。
        func looksLikeIKE(_ d: Data) -> Bool {
            guard d.count >= 28, d[d.startIndex + 17] == 0x10 else { return false }
            guard let len = d.uint32BE(at: 24), Int(len) == d.count else { return false }
            return true
        }
        if looksLikeIKE(data) { return data }
        if data.count >= 32 {
            let inner = data.slice(4, data.count - 4)
            if looksLikeIKE(inner) { return inner }
        }
        return nil
    }

    private func receivePacket(timeout: TimeInterval) throws -> (IKEPacket?, Data?) {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            let remaining = max(0.05, deadline.timeIntervalSinceNow)
            guard let data = try transport.receive(timeout: remaining) else { return (nil, nil) }
            if data.count == 1 && data[data.startIndex] == 0xff { continue } // keepalive
            if let ike = ikeData(from: data) {
                let pkt = try IKEPacket(data: ike)
                return (pkt, nil)
            }
            return (nil, data) // ESP
        }
        return (nil, nil)
    }

    private func expect(exchange: UInt8, messageID: UInt32, timeout: TimeInterval,
                        description: String) throws -> IKEPacket {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            let (pkt, esp) = try receivePacket(timeout: deadline.timeIntervalSinceNow)
            if esp != nil { continue }
            guard let pkt else { break }
            if pkt.exchange == exchange && pkt.messageID == messageID {
                return pkt
            }
            trace("忽略 IKE exchange=\(pkt.exchange) mid=\(pkt.messageID) len=\(pkt.raw.count) flags=0x\(String(format: "%02x", pkt.flags)) next=\(pkt.nextPayload) payloads=\(pkt.payloads.map { $0.type })")
            trace("raw=\(pkt.raw.hexString)")
            if pkt.exchange == ExchangeType.informational.rawValue && pkt.flags & 0x01 != 0 {
                if let inner = try? decryptInformational(pkt) {
                    info("收到加密 Informational，payloads=\(inner.map { $0.type })")
                    if let n = inner.first(where: { $0.type == PayloadType.notification.rawValue }) {
                        try notifyType(from: n.body)
                    }
                    if let d = inner.first(where: { $0.type == PayloadType.delete.rawValue }) {
                        info("网关发送 DELETE（通知长度 \(d.body.count)）")
                    }
                } else {
                    throw IKEError.auth("网关返回了加密通知但无法解密：PSK 或门户会话可能已失效，请重新登录")
                }
            }
            if pkt.exchange == ExchangeType.informational.rawValue, pkt.flags & 0x01 == 0 {
                if let n = pkt.payload(.notification) {
                    let b = n.body
                    if b.count >= 8 {
                        let proto = b[b.startIndex + 4]
                        let spiSize = Int(b[b.startIndex + 5])
                        let nType = b.uint16BE(at: 6) ?? 0
                        let dataStart = 8 + spiSize
                        let data = dataStart < b.count ? b.slice(dataStart, b.count - dataStart) : Data()
                        info("网关 Notify type=\(nType) proto=\(proto) data=\(data.hexString)")
                    }
                }
            }
        }
        throw IKEError.timeout(description)
    }

    private func parseNotify(_ pkt: IKEPacket) throws {
        if let n = pkt.payload(.notification) {
            try notifyType(from: n.body)
        }
    }

    private func parseNotifyPayload(_ payloads: [IKEEncoding.ParsedPayload]) throws {
        if let n = payloads.first(where: { $0.type == PayloadType.notification.rawValue }) {
            try notifyType(from: n.body)
        }
    }

    /// 解密网关的 Informational（供数据面判断 DELETE / DPD）。
    public func informationalPayloads(_ pkt: IKEPacket) -> [IKEEncoding.ParsedPayload]? {
        (try? decryptInformational(pkt)) ?? pkt.payloads
    }

    private func decryptInformational(_ pkt: IKEPacket) throws -> [IKEEncoding.ParsedPayload] {
        guard let k = keys else { throw IKEError.protocolError("缺少 IKE 密钥") }
        guard pkt.flags & 0x01 != 0, pkt.raw.count > 28 else {
            throw IKEError.protocolError("Informational 未加密")
        }
        let ct = pkt.raw.slice(28, pkt.raw.count - 28)
        var bases: [(String, Data)] = []
        if !lastBlockMM6.isEmpty { bases.append(("mm6", lastBlockMM6)) }
        if !lastBlockMM5.isEmpty { bases.append(("mm5", lastBlockMM5)) }
        if !phase1IV.isEmpty { bases.append(("phase1", phase1IV)) }
        bases.append(("zero", Data(repeating: 0, count: 16)))
        for (name, base) in bases {
            let iv = Crypto.sha1(base + midBytes(pkt.messageID)).prefix(16)
            guard let plain = try? Crypto.aesCBCDecrypt(ct, key: k.encryptionKey, iv: iv) else {
                continue
            }
            let parsed = IKEEncoding.parse(plain, firstPayload: pkt.nextPayload, offset: 0)
            info("Informational IV \(name)+mid -> plain=\(plain.hexString)")
            if plain.count >= 36 {
                let t = plain.uint16BE(at: 34) ?? 0
                info("  tail notify? bytes24..=\(plain.slice(24, min(20, plain.count - 24)).hexString) type=\(t)")
            }
            if !parsed.isEmpty {
                info("Informational 使用 \(name) IV 解密，payloads=\(parsed.map { $0.type })")
                return parsed
            }
        }
        throw IKEError.protocolError("无法解密 Informational")
    }

    private func notifyType(from body: Data) throws {
        // Notification: DOI(4) protocol(1) spiSize(1) notifyType(2) [SPI] [data]
        guard body.count >= 8 else { return }
        let notifyType = body.uint16BE(at: 6) ?? 0
        if notifyType != 0 {
            // RFC 2408 §3.14.1 通知类型
            let names: [UInt16: String] = [
                4: "INVALID_COOKIE", 7: "INVALID_EXCHANGE_TYPE",
                9: "INVALID_MESSAGE_ID", 11: "INVALID_SPI",
                12: "INVALID_TRANSFORM_ID", 14: "NO_PROPOSAL_CHOSEN",
                15: "BAD_PROPOSAL_SYNTAX", 16: "PAYLOAD_MALFORMED",
                17: "INVALID_KEY_INFORMATION", 18: "INVALID_ID_INFORMATION",
                23: "INVALID_HASH_INFORMATION", 24: "AUTHENTICATION_FAILED",
                25: "ADDRESS_NOTIFICATION", 26: "NOTIFY_SA_LIFETIME",
            ]
            throw IKEError.notify(names[notifyType] ?? "notify \(notifyType)")
        }
    }

    // MARK: - Handshake

    public func handshake() throws {
        try mm1()
        try mm2()
        try mm3()
        try mm4()
        try mm5()
        try mm6()
        try quickMode()
        try addrRule()
        established = true
        info("IKE/ESP 隧道已建立：\(profile.clientID) -> \(profile.serverID)  VIP \(profile.vip)")
    }

    private func mm1() throws {
        let sa = PayloadBuilder.ikeSAPayload(lifetime: UInt32(profile.ikeLifetime + 5))
        saPayloadBody = sa.body
        var payloads: [RawPayload] = [sa]
        payloads.append(contentsOf: PayloadBuilder.clientVendorIDs.map {
            PayloadBuilder.vendorIDPayload($0)
        })
        let body = IKEEncoding.chain(payloads)
        let packet = makePacket(nextPayload: PayloadType.securityAssociation.rawValue,
                                exchange: ExchangeType.identityProtection.rawValue,
                                flags: 0, messageID: 0, body: body)
        info("MM1 -> \(profile.ikeEndpoint) (\(28 + body.count) bytes)")
        try sendPlain(packet)
    }

    private func mm2() throws {
        let pkt = try expect(exchange: ExchangeType.identityProtection.rawValue,
                             messageID: 0, timeout: 10, description: "等待 MM2")
        guard pkt.responderCookie != Data(count: 8) else {
            throw IKEError.protocolError("MM2 没有 responder cookie")
        }
        responderCookie = pkt.responderCookie
        try parseNotify(pkt)
        guard let sa = pkt.payload(.securityAssociation) else {
            info("MM2 len=\(pkt.raw.count) next=\(pkt.nextPayload) flags=0x\(String(format: "%02x", pkt.flags)) types=\(pkt.payloads.map { $0.type })")
            info("MM2 raw=\(pkt.raw.hexString)")
            throw IKEError.protocolError("MM2 缺少 SA")
        }
        guard sa.body.count >= 4 else { throw IKEError.protocolError("MM2 SA 太短") }
        info("MM2 <- 已选提议（AES-128 / SHA1 / MODP1024）")
    }

    private func mm3() throws {
        let kp = try DiffieHellman.generateKeyPair()
        dhKeyPair = kp
        dhPublicI = kp.publicValue
        nonceI = try Crypto.randomBytes(32)

        let ke = PayloadBuilder.keyExchangePayload(publicValue: kp.publicValue)
        let nonce = PayloadBuilder.noncePayload(nonceI)
        let natSrc = PayloadBuilder.natDPayload(address: transport.localAddress,
                                                port: transport.localPort)
        let natDst = PayloadBuilder.natDPayload(address: profile.ikeHost,
                                                port: UInt16(profile.ikePort))
        let body = IKEEncoding.chain([ke, nonce, natSrc, natDst])
        let packet = makePacket(nextPayload: PayloadType.keyExchange.rawValue,
                                exchange: ExchangeType.identityProtection.rawValue,
                                flags: 0, messageID: 0, body: body)
        info("MM3 -> KE + Nonce + NAT-D (\(28 + body.count) bytes)")
        try sendPlain(packet)
    }

    private func mm4() throws {
        let pkt = try expect(exchange: ExchangeType.identityProtection.rawValue,
                             messageID: 0, timeout: 10, description: "等待 MM4")
        guard let ke = pkt.payload(.keyExchange), ke.body.count >= 64 else {
            throw IKEError.protocolError("MM4 缺少 KE")
        }
        let peerPub = ke.body
        guard let nonce = pkt.payload(.nonce) else {
            throw IKEError.protocolError("MM4 缺少 Nonce")
        }
        nonceR = nonce.body
        peerPublic = peerPub
        guard let kp = dhKeyPair else { throw IKEError.protocolError("内部错误：DH 未初始化") }
        let shared = try DiffieHellman.sharedSecret(privateExponent: kp.privateExponent,
                                                    peerPublicValue: peerPublic)
        trace("DH shared secret \(shared.count) bytes")

        let psk = Data(profile.psk.utf8)
        let skeyid = Crypto.hmacSHA1(key: psk, data: nonceI + nonceR)
        let zero = Data([0x00]), one = Data([0x01]), two = Data([0x02])
        let skeyidD = Crypto.hmacSHA1(key: skeyid,
                                      data: shared + initiatorCookie + responderCookie + zero)
        let skeyidA = Crypto.hmacSHA1(key: skeyid,
                                      data: skeyidD + shared + initiatorCookie + responderCookie + one)
        let skeyidE = Crypto.hmacSHA1(key: skeyid,
                                      data: skeyidA + shared + initiatorCookie + responderCookie + two)
        keys = IKEKeys(skeyid: skeyid, skeyidD: skeyidD, skeyidA: skeyidA,
                       skeyidE: skeyidE, encryptionKey: skeyidE.prefix(16))
        phase1IV = Crypto.sha1(dhPublicI + peerPublic).prefix(16)
        info("MM4 <- 密钥派生完成")
    }

    private func mm5() throws {
        guard let k = keys else { throw IKEError.protocolError("缺少 IKE 密钥") }
        var idData = Data(profile.clientID.utf8)
        if let override = ProcessInfo.processInfo.environment["V5VPN_ID_VALUE"], !override.isEmpty {
            idData = Data(override.utf8)
        }
        if let suffix = ProcessInfo.processInfo.environment["V5VPN_ID_SUFFIX"], !suffix.isEmpty {
            idData.append(Data(suffix.utf8))
        }
        // 诊断用：Windows 端 strongSwan 用 "keyid:<session>" 语法创建 ID，
        // 正常会把前缀去掉；这里允许加回前缀，验证网关是否按原始字符串匹配。
        if let prefix = ProcessInfo.processInfo.environment["V5VPN_ID_PREFIX"], !prefix.isEmpty {
            idData = Data(prefix.utf8) + idData
        }
        if idNul { idData.append(0) }
        // 诊断用：某些厂商实现会在 ID 末尾追加 4 字节会话标签（VIP/端口等）。
        if let hx = ProcessInfo.processInfo.environment["V5VPN_ID_SUFFIX_HEX"] {
            var bytes = [UInt8]()
            var i = hx.startIndex
            while i < hx.endIndex {
                let j = hx.index(i, offsetBy: 2, limitedBy: hx.endIndex) ?? hx.endIndex
                if let b = UInt8(hx[i..<j], radix: 16) { bytes.append(b) }
                i = j
            }
            idData.append(contentsOf: bytes)
        }
        let id = PayloadBuilder.identificationPayload(type: .keyID,
                                                     protocolID: idProtocol,
                                                     port: idPort,
                                                     data: idData)
        let hashInput = dhPublicI + peerPublic + initiatorCookie + responderCookie
            + saPayloadBody + id.body
        let hash = Crypto.hmacSHA1(key: k.skeyid, data: hashInput)
        let inner = IKEEncoding.chain([id, PayloadBuilder.hashPayload(hash)])
        guard let enc = try? Crypto.aesCBCEncrypt(IKEEncoding.pad16(inner),
                                                  key: k.encryptionKey, iv: phase1IV) else {
            throw IKEError.protocolError("MM5 加密失败")
        }
        lastBlockMM5 = enc.slice(enc.count - 16, 16)
        let packet = makePacket(nextPayload: PayloadType.identification.rawValue,
                                exchange: ExchangeType.identityProtection.rawValue,
                                flags: 0x01, messageID: 0, body: enc)
        info("MM5 -> ID(\(profile.clientID)) proto=\(idProtocol) port=\(idPort) nul=\(idNul) + HASH (\(packet.count) bytes)")
        try sendPlain(packet)
    }

    private func mm6() throws {
        guard let k = keys else { throw IKEError.protocolError("缺少 IKE 密钥") }
        let pkt = try expect(exchange: ExchangeType.identityProtection.rawValue,
                             messageID: 0, timeout: 10, description: "等待 MM6")
        if pkt.flags & 0x01 == 0 {
            info("MM6 len=\(pkt.raw.count) next=\(pkt.nextPayload) types=\(pkt.payloads.map { $0.type })")
            info("MM6 raw=\(pkt.raw.hexString)")
            try parseNotify(pkt)
        }
        guard pkt.flags & 0x01 != 0 else { throw IKEError.protocolError("MM6 未加密") }
        let ciphertext = pkt.raw.slice(28, pkt.raw.count - 28)
        let plain = try Crypto.aesCBCDecrypt(ciphertext, key: k.encryptionKey, iv: lastBlockMM5)
        let inner = IKEEncoding.parse(plain, firstPayload: pkt.nextPayload, offset: 0)
        guard let idP = inner.first(where: { $0.type == PayloadType.identification.rawValue }),
              let hashP = inner.first(where: { $0.type == PayloadType.hash.rawValue }) else {
            throw IKEError.protocolError("MM6 缺少 ID/HASH")
        }
        let peerIDBody = idP.body
        let peerHash = hashP.body
        // Verify HASH_R: prf(SKEYID, g^xr | g^xi | CKY-R | CKY-I | SAi_b | IDir_b)
        if !peerPublic.isEmpty {
            let input = peerPublic + dhPublicI + responderCookie + initiatorCookie
                + saPayloadBody + peerIDBody
            let expected = Crypto.hmacSHA1(key: k.skeyid, data: input)
            if expected != peerHash {
                trace("警告：MM6 HASH 校验不一致（继续）")
            }
        }
        if idP.body.count >= 8 && idP.body[idP.body.startIndex] == 1 {
            let addr = idP.body.slice(4, 4)
            let ip = "\(addr[0]).\(addr[1]).\(addr[2]).\(addr[3])"
            if ip != profile.serverID {
                trace("警告：服务端身份为 \(ip)，配置为 \(profile.serverID)")
            }
        }
        lastBlockMM6 = ciphertext.slice(ciphertext.count - 16, 16)
        info("MM6 <- IKE SA established")
    }

    private var peerPublic = Data()

    private func quickMode() throws {
        guard let k = keys else { throw IKEError.protocolError("缺少 IKE 密钥") }
        let mid = try Crypto.randomUInt32()
        lastQMMid = mid
        let spiI = try Crypto.randomUInt32()
        let env = ProcessInfo.processInfo.environment
        let nonceLen = Int(env["V5VPN_QM_NONCE"] ?? "") ?? 20
        qmNonceI = try Crypto.randomBytes(nonceLen)
        let spiIBytes = withUnsafeBytes(of: spiI.bigEndian) { Data($0) }

        let sa = PayloadBuilder.espSAPayload(spi: spiI, lifetime: UInt32(profile.espLifetime))
        let nonce = PayloadBuilder.noncePayload(qmNonceI)
        let idci: RawPayload
        let idcr: RawPayload
        // 与 strongSwan id_payload_create_from_ts 一致：
        // VIP/32 是 host -> ID_IPV4_ADDR；0.0.0.0/0 不是 host -> ID_IPV4_ADDR_SUBNET。
        switch env["V5VPN_QM_IDTYPE"] ?? "mixed" {
        case "addr":
            let a = env["V5VPN_QM_IDCI"] ?? profile.vip
            let b = env["V5VPN_QM_IDCR"] ?? "0.0.0.0"
            idci = PayloadBuilder.identificationPayload(type: .ipv4, protocolID: 0, port: 0,
                                                       data: Data(IPv4.parse(a)))
            idcr = PayloadBuilder.identificationPayload(type: .ipv4, protocolID: 0, port: 0,
                                                       data: Data(IPv4.parse(b)))
        case "subnet":
            idci = PayloadBuilder.trafficSelectorPayload(address: profile.vip, prefix: 32)
            idcr = PayloadBuilder.trafficSelectorPayload(address: "0.0.0.0", prefix: 0)
        default:
            idci = PayloadBuilder.identificationPayload(type: .ipv4, protocolID: 0, port: 0,
                                                       data: Data(IPv4.parse(profile.vip)))
            idcr = PayloadBuilder.trafficSelectorPayload(address: "0.0.0.0", prefix: 0)
        }
        // The HASH covers the payload chain as it will appear on the wire,
        // including each payload's next-payload byte (HASH itself excluded).
        let afterHash = IKEEncoding.chain([sa, nonce, idci, idcr])
        let hash1 = Crypto.hmacSHA1(key: k.skeyidA, data: midBytes(mid) + afterHash)
        let inner = IKEEncoding.chain([PayloadBuilder.hashPayload(hash1), sa, nonce, idci, idcr])
        // IKEv1 Phase-2 初始 IV = HASH(MM6 最后一个密文块 | MsgID)
        let iv = Crypto.sha1(lastBlockMM6 + midBytes(mid)).prefix(16)
        let enc = try Crypto.aesCBCEncrypt(IKEEncoding.pad16(inner), key: k.encryptionKey, iv: iv)
        lastBlockQM1 = enc.slice(enc.count - 16, 16)
        lastBlockQM2 = Data()
        let packet = makePacket(nextPayload: PayloadType.hash.rawValue,
                                exchange: ExchangeType.quickMode.rawValue,
                                flags: 0x01, messageID: mid, body: enc)
        info("QM1 -> ESP SA (SPI 0x\(String(spiI, radix: 16))) (\(packet.count) bytes)")
        try sendPlain(packet)

        // QM2
        let qm2 = try expect(exchange: ExchangeType.quickMode.rawValue,
                             messageID: mid, timeout: 10, description: "等待 QM2")
        let ct2 = qm2.raw.slice(28, qm2.raw.count - 28)
        let plain2 = try Crypto.aesCBCDecrypt(ct2, key: k.encryptionKey, iv: lastBlockQM1)
        let inner2 = IKEEncoding.parse(plain2, firstPayload: qm2.nextPayload, offset: 0)
        try parseNotifyPayload(inner2)
        guard let saP = inner2.first(where: { $0.type == PayloadType.securityAssociation.rawValue }),
              let nonceP = inner2.first(where: { $0.type == PayloadType.nonce.rawValue }) else {
            throw IKEError.protocolError("QM2 缺少 SA/Nonce")
        }
        let spiR = try responderSPI(from: saP.body)
        nonceR = nonceP.body
        lastBlockQM2 = ct2.slice(ct2.count - 16, 16)

        let qm2AfterHash = inner2.filter { $0.type != PayloadType.hash.rawValue }
            .reduce(Data()) { $0 + $1.encoded }
        if let hashP = inner2.first(where: { $0.type == PayloadType.hash.rawValue }) {
            let expected = Crypto.hmacSHA1(key: k.skeyidA,
                                           data: midBytes(mid) + qmNonceI + qm2AfterHash)
            if expected != hashP.body { trace("警告：QM2 HASH 校验不一致（继续）") }
        }

        let spiRBytes = withUnsafeBytes(of: spiR.bigEndian) { Data($0) }
        let seedOut = Data([ProtocolID.esp.rawValue]) + spiRBytes + qmNonceI + nonceR
        let seedIn = Data([ProtocolID.esp.rawValue]) + spiIBytes + qmNonceI + nonceR
        let kmOut = Crypto.prfPlus(key: k.skeyidD, seed: seedOut, length: 36)
        let kmIn = Crypto.prfPlus(key: k.skeyidD, seed: seedIn, length: 36)
        espKeys = ESPKeys(outSPI: spiR, inSPI: spiI,
                          outEncKey: kmOut.prefix(16), outAuthKey: kmOut.slice(16, 20),
                          inEncKey: kmIn.prefix(16), inAuthKey: kmIn.slice(16, 20))
        info("QM2 <- CHILD_SA established  SPI \(String(spiI, radix: 16))_i \(String(spiR, radix: 16))_o")
    }

    private func responderSPI(from saBody: Data) throws -> UInt32 {
        guard saBody.count >= 20 else { throw IKEError.protocolError("QM2 SA 太短") }
        // DOI(4) + situation(4) + proposal header(8) + SPI(4)
        guard let spi = saBody.uint32BE(at: 16) else {
            throw IKEError.protocolError("无法读取响应方 SPI")
        }
        return spi
    }

    private func midBytes(_ mid: UInt32) -> Data {
        var d = Data()
        d.appendUInt32BE(mid)
        return d
    }

    private func addrRule() throws {
        guard let k = keys else { throw IKEError.protocolError("缺少 IKE 密钥") }
        let addrs = profile.addrRuleAddrs.map { IPv4.components($0) }
        let rule = PayloadBuilder.AddressRule(vip: profile.vip,
                                              addrs: addrs,
                                              names: profile.addrRuleNames)
        let mid = lastQMMid
        let hash3 = Crypto.hmacSHA1(key: k.skeyidA,
                                    data: Data([0x00]) + midBytes(mid) + qmNonceI + nonceR)
        let inner = IKEEncoding.chain([PayloadBuilder.hashPayload(hash3), rule.payload])
        let iv = lastBlockQM2
        let enc = try Crypto.aesCBCEncrypt(IKEEncoding.pad16(inner),
                                           key: k.encryptionKey, iv: iv)
        let packet = makePacket(nextPayload: PayloadType.hash.rawValue,
                                exchange: ExchangeType.quickMode.rawValue,
                                flags: 0x01, messageID: mid, body: enc)
        info("ADDRULE -> \(addrs.count) 个地址 / \(profile.addrRuleNames.count) 个名称 (\(packet.count) bytes)")
        try sendPlain(packet)
    }

    private var lastQMMid: UInt32 = 0

    // MARK: - Established data path helpers

    public func sendKeepalive() throws {
        try transport.send(Data([0xff]))
    }

    public func sendESP(_ packet: Data) throws {
        try transport.send(try espEncrypt(packet))
    }

    /// 只加密，不发送；便于调试不同的 UDP 封装端口。
    public func espEncrypt(_ packet: Data) throws -> Data {
        guard let keys = espKeys else { throw IKEError.protocolError("ESP SA 未建立") }
        return try ESPEngine.encrypt(packet: packet, keys: keys, sequence: &espSequence)
    }

    private var espSequence: UInt32 = 0

    public enum Inbound {
        case ike(IKEPacket)
        case esp(Data)
        case keepalive
    }

    public func receiveInbound(timeout: TimeInterval) throws -> Inbound? {
        guard let data = try transport.receive(timeout: timeout) else { return nil }
        if data.count == 1 && data[data.startIndex] == 0xff { return .keepalive }
        if let ike = ikeData(from: data) {
            return .ike(try IKEPacket(data: ike))
        }
        return .esp(data)
    }
}

// The profile's server DH value must survive from MM4 to MM6.
extension IKESession {
    fileprivate var storedPeerPublic: Data { peerPublic }
}
