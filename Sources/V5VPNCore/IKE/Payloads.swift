import Foundation

// IKEv1 payload type numbers
public enum PayloadType: UInt8 {
    case none = 0
    case securityAssociation = 1
    case proposal = 2
    case transform = 3
    case keyExchange = 4
    case identification = 5
    case certificate = 6
    case certificateRequest = 7
    case hash = 8
    case signature = 9
    case nonce = 10
    case notification = 11
    case delete = 12
    case vendorID = 13
    case addressRule = 18      // private V5VPN payload (0x12)
    case natD = 20
    case natOA = 21
}

public enum ExchangeType: UInt8 {
    case base = 1
    case identityProtection = 2
    case authenticationOnly = 3
    case aggressive = 4
    case informational = 5
    case quickMode = 32
}

public enum ProtocolID: UInt8 {
    case ike = 1
    case esp = 3
}

public enum IDType: UInt8 {
    case ipv4 = 1
    case fqdn = 2
    case userFQDN = 3
    // RFC 2407 §4.6.2: ID_KEY_ID = 11（type 3 是 ID_USER_FQDN，网关会按 FQDN 查表导致 INVALID_ID_INFORMATION）
    case keyID = 11
    case ipv4Subnet = 4
    case ipv6 = 5
}

public struct RawPayload {
    public let type: UInt8
    public let encoded: Data

    public init(type: UInt8, body: Data) {
        self.type = type
        var d = Data()
        d.append(0)                                  // next payload, filled below
        d.append(0)
        d.appendUInt16BE(UInt16(4 + body.count))
        d.append(body)
        self.encoded = d
    }

    public var body: Data { encoded.slice(4, encoded.count - 4) }
}

public enum IKEEncoding {
    /// Encode a payload chain, setting every next-payload field.
    public static func chain(_ payloads: [RawPayload]) -> Data {
        var out = Data()
        for (idx, p) in payloads.enumerated() {
            var e = p.encoded
            e[e.startIndex] = idx + 1 < payloads.count ? payloads[idx + 1].type : 0
            out.append(e)
        }
        return out
    }

    public static func chainLength(_ payloads: [RawPayload]) -> Int {
        payloads.reduce(0) { $0 + $1.encoded.count }
    }

    public struct ParsedPayload {
        public let type: UInt8
        public let encoded: Data
        public var body: Data { encoded.slice(4, encoded.count - 4) }
    }

    public static func parse(_ packet: Data, firstPayload: UInt8,
                             offset: Int = 28) -> [ParsedPayload] {
        var result: [ParsedPayload] = []
        var next = firstPayload
        var pos = offset
        while next != 0 && pos + 4 <= packet.count {
            guard let rawLen = packet.uint16BE(at: pos + 2), rawLen >= 4 else { break }
            let len = Int(rawLen)
            guard pos + len <= packet.count else { break }
            let encoded = packet.slice(pos, len)
            result.append(ParsedPayload(type: next, encoded: encoded))
            next = packet[pos]
            pos += len
        }
        return result
    }
}

public enum PayloadBuilder {
    // MARK: - IKE SA (main mode, first message)

    /// Exact proposal observed from the Windows client in vpn-addrules.pcapng,
    /// with the lifetime the client sends (68405 = XML 68400 + 5).
    public static func ikeSAPayload(lifetime: UInt32 = 68405) -> RawPayload {
        var body = Data()
        body.appendUInt32BE(1)                      // DOI: IPsec
        body.appendUInt32BE(1)                      // Situation: identity only

        var transform = Data()
        transform.appendUInt16BE(0)                 // last / reserved
        transform.appendUInt16BE(40)                // transform length
        transform.append(1)                         // transform number
        transform.append(1)                         // transform ID: KEY_IKE
        transform.appendUInt16BE(0)
        transform.appendUInt16BE(0x8001); transform.appendUInt16BE(7)    // AES-CBC
        transform.appendUInt16BE(0x800e); transform.appendUInt16BE(128)  // key length
        transform.appendUInt16BE(0x8002); transform.appendUInt16BE(2)    // SHA1
        transform.appendUInt16BE(0x8004); transform.appendUInt16BE(2)    // MODP 1024
        transform.appendUInt16BE(0x8003); transform.appendUInt16BE(1)    // PSK
        transform.appendUInt16BE(0x800b); transform.appendUInt16BE(1)    // seconds
        transform.appendUInt16BE(0x000c)
        transform.appendUInt16BE(4)
        transform.appendUInt32BE(lifetime)

        var proposal = Data()
        proposal.appendUInt16BE(0)                  // last / reserved
        proposal.appendUInt16BE(UInt16(8 + transform.count))
        proposal.append(1)                          // proposal number
        proposal.append(ProtocolID.ike.rawValue)
        proposal.append(0)                          // SPI size
        proposal.append(1)                          // transform count
        proposal.append(transform)

        body.append(proposal)
        return RawPayload(type: PayloadType.securityAssociation.rawValue, body: body)
    }

    /// Vendor IDs sent by the Windows client (copied byte-for-byte from the pcap).
    public static let clientVendorIDs: [Data] = [
        Data([0x09, 0x00, 0x26, 0x89, 0xdf, 0xd6, 0xb7, 0x12]),
        Data([0xaf, 0xca, 0xd7, 0x13, 0x68, 0xa1, 0xf1, 0xc9,
              0x6b, 0x86, 0x96, 0xfc, 0x77, 0x57, 0x01, 0x00]),
        Data([0x40, 0x48, 0xb7, 0xd5, 0x6e, 0xbc, 0xe8, 0x85,
              0x25, 0xe7, 0xde, 0x7f, 0x00, 0xd6, 0xc2, 0xd3,
              0x80, 0x00, 0x00, 0x00]),
        Data([0x90, 0xfb, 0xa3, 0xcf, 0x65, 0xe3, 0x11, 0xf6,
              0x29, 0xe7, 0x1f, 0x26, 0x03, 0x53, 0x0b, 0x87]),
        Data([0x4a, 0x13, 0x1c, 0x81, 0x07, 0x03, 0x58, 0x45,
              0x5c, 0x57, 0x28, 0xf2, 0x0e, 0x95, 0x45, 0x2f]),
        Data([0x90, 0xcb, 0x80, 0x91, 0x3e, 0xbb, 0x69, 0x6e,
              0x08, 0x63, 0x81, 0xb5, 0xec, 0x42, 0x7b, 0x1f]),
        Data("1234IPV4".utf8) + Data([0x00]),
    ]

    public static func vendorIDPayload(_ vid: Data) -> RawPayload {
        RawPayload(type: PayloadType.vendorID.rawValue, body: vid)
    }

    // MARK: - Key exchange / nonce / NAT-D

    public static func keyExchangePayload(publicValue: Data) -> RawPayload {
        // IKEv1 KE payload contains only the Diffie-Hellman public value; the
        // group is carried in the SA transform attribute.
        RawPayload(type: PayloadType.keyExchange.rawValue, body: publicValue)
    }

    public static func noncePayload(_ nonce: Data) -> RawPayload {
        RawPayload(type: PayloadType.nonce.rawValue, body: nonce)
    }

    public static func natDPayload(address: String, port: UInt16) -> RawPayload {
        var data = Data()
        data.append(contentsOf: IPv4.parse(address))
        data.appendUInt16BE(port)
        return RawPayload(type: PayloadType.natD.rawValue, body: Crypto.sha1(data))
    }

    public static func identificationPayload(type: IDType, protocolID: UInt8,
                                             port: UInt16, data: Data) -> RawPayload {
        var body = Data()
        body.append(type.rawValue)
        body.append(protocolID)
        body.appendUInt16BE(port)
        body.append(data)
        return RawPayload(type: PayloadType.identification.rawValue, body: body)
    }

    public static func keyIDPayload(_ keyID: String) -> RawPayload {
        identificationPayload(type: .keyID, protocolID: 0, port: 0,
                              data: Data(keyID.utf8))
    }

    public static func ipv4IDPayload(_ address: String) -> RawPayload {
        identificationPayload(type: .ipv4, protocolID: 0, port: 0,
                              data: Data(IPv4.parse(address)))
    }

    public static func hashPayload(_ hash: Data) -> RawPayload {
        RawPayload(type: PayloadType.hash.rawValue, body: hash)
    }

    public static func trafficSelectorPayload(address: String, prefix: Int) -> RawPayload {
        var body = Data()
        body.append(contentsOf: IPv4.parse(address))
        body.append(contentsOf: IPv4.parse(IPv4.mask(prefix)))
        return identificationPayload(type: .ipv4Subnet, protocolID: 0, port: 0, data: body)
    }

    // MARK: - ESP SA (quick mode)

    public static func espSAPayload(spi: UInt32, lifetime: UInt32 = 61200) -> RawPayload {
        let env = ProcessInfo.processInfo.environment
        // IKEv1 Phase-2 属性编号与 Phase-1 完全不同（RFC 2407 §4.5）：
        // 1 SA Life Type, 2 SA Life Duration, 3 Group, 4 Encap Mode,
        // 5 Auth Algorithm, 6 Key Length, 11 ESN。
        var attrs = Data()
        if env["V5VPN_QM_NOKEYLEN"] != "1" {
            attrs.appendUInt16BE(0x8006); attrs.appendUInt16BE(128)   // key length
        }
        attrs.appendUInt16BE(0x8005); attrs.appendUInt16BE(2)         // auth algorithm: HMAC-SHA1
        if let pfs = UInt16(env["V5VPN_QM_PFS"] ?? ""), pfs != 0 {
            attrs.appendUInt16BE(0x8003); attrs.appendUInt16BE(pfs)   // group description
        }
        // NAT 检测到后 strongSwan 用 UDP_TUNNEL(3)，否则 TUNNEL(1)
        attrs.appendUInt16BE(0x8004)
        attrs.appendUInt16BE(UInt16(env["V5VPN_QM_ENCAP"] ?? "") ?? 3)
        attrs.appendUInt16BE(0x8001); attrs.appendUInt16BE(1)         // SA life type: seconds
        if lifetime <= 0xFFFF {
            attrs.appendUInt16BE(0x8002); attrs.appendUInt16BE(UInt16(lifetime))
        } else {
            attrs.appendUInt16BE(0x0002); attrs.appendUInt16BE(4)
            attrs.appendUInt32BE(lifetime)
        }

        var transform = Data()
        transform.appendUInt16BE(0)
        transform.appendUInt16BE(UInt16(8 + attrs.count))
        transform.append(1)                         // transform number
        transform.append(12)                        // transform ID: ESP AES-CBC
        transform.appendUInt16BE(0)
        transform.append(attrs)

        let propNum = UInt8(env["V5VPN_QM_PROPNO"] ?? "") ?? 1
        var proposal = Data()
        proposal.appendUInt16BE(0)
        proposal.appendUInt16BE(UInt16(8 + 4 + transform.count))
        proposal.append(propNum)                    // proposal number
        proposal.append(ProtocolID.esp.rawValue)
        proposal.append(4)                          // SPI size
        proposal.append(1)                          // transform count
        proposal.appendUInt32BE(spi)
        proposal.append(transform)

        var body = Data()
        if env["V5VPN_QM_NO_DOI"] != "1" {
            body.appendUInt32BE(1)                  // DOI: IPsec
            body.appendUInt32BE(1)                  // Situation: identity only
        }
        body.append(proposal)
        return RawPayload(type: PayloadType.securityAssociation.rawValue, body: body)
    }

    // MARK: - AddressRule (private payload type 18)

    public struct AddressRule {
        public let vip: String
        public let addrs: [(String, String)]        // (address, dotted mask)
        public let names: [String]

        public init(vip: String, addrs: [(String, String)], names: [String]) {
            self.vip = vip
            self.addrs = addrs
            self.names = names
        }

        public var chunk: Data {
            var c = Data()
            c.append(contentsOf: IPv4.parse(vip))
            c.appendUInt32BE(UInt32(addrs.count))
            for (a, m) in addrs {
                c.append(contentsOf: IPv4.parse(a))
                c.append(contentsOf: IPv4.parse(m))
            }
            c.appendUInt32BE(UInt32(names.count))
            for n in names {
                let b = Data(n.utf8)
                c.append(UInt8(truncatingIfNeeded: b.count))
                c.append(b)
            }
            return c
        }

        public var payload: RawPayload {
            RawPayload(type: PayloadType.addressRule.rawValue, body: chunk)
        }

        /// IKE message length for [HASH][ADDRULE], padded to AES blocks.
        public var messageLength: Int {
            28 + IKEEncoding.pad16Length(24 + 4 + chunk.count)
        }
    }
}

public extension IKEEncoding {
    static func pad16(_ data: Data) -> Data {
        // strongSwan always adds 1...16 bytes of padding, even when the
        // plaintext is already block-aligned.
        let n = 16 - (data.count % 16)
        return data + Data(repeating: 0, count: n)
    }

    static func pad16Length(_ n: Int) -> Int {
        n + (16 - (n % 16))
    }
}

public enum IPv4 {
    public static func parse(_ text: String) -> [UInt8] {
        let parts = text.split(separator: ".")
        if parts.count != 4 { return [0, 0, 0, 0] }
        return parts.map { UInt8(clamping: Int($0) ?? 0) }
    }

    public static func mask(_ prefix: Int) -> String {
        let p = max(0, min(32, prefix))
        let v: UInt32 = p == 0 ? 0 : (0xFFFF_FFFF << (32 - p)) & 0xFFFF_FFFF
        return "\((v >> 24) & 0xff).\((v >> 16) & 0xff).\((v >> 8) & 0xff).\(v & 0xff)"
    }

    public static func network(_ cidr: String) -> String {
        let comps = cidr.split(separator: "/")
        let ip = parse(String(comps[0]))
        let prefix = comps.count > 1 ? (Int(comps[1]) ?? 32) : 32
        let value = (UInt32(ip[0]) << 24) | (UInt32(ip[1]) << 16) |
                    (UInt32(ip[2]) << 8) | UInt32(ip[3])
        let m: UInt32 = prefix == 0 ? 0 : (0xFFFF_FFFF << (32 - prefix)) & 0xFFFF_FFFF
        let net = value & m
        return "\((net >> 24) & 0xff).\((net >> 16) & 0xff).\((net >> 8) & 0xff).\(net & 0xff)/\(prefix)"
    }

    public static func components(_ cidr: String) -> (String, String) {
        let comps = cidr.split(separator: "/")
        let addr = String(comps[0])
        let prefix = comps.count > 1 ? (Int(comps[1]) ?? 32) : 32
        return (addr, mask(prefix))
    }
}
