import Foundation

public enum ESPError: Error, CustomStringConvertible {
    case shortPacket
    case badSPI
    case badICV
    case badPadding
    case badNextHeader(UInt8)

    public var description: String {
        switch self {
        case .shortPacket: return "ESP 报文过短"
        case .badSPI: return "ESP SPI 不匹配"
        case .badICV: return "ESP 完整性校验失败"
        case .badPadding: return "ESP 填充错误"
        case .badNextHeader(let h): return "ESP 内层协议不是 IPv4 (\(h))"
        }
    }
}

public enum ESPEngine {
    /// Encrypt one inner IPv4 packet in tunnel mode (ESP-in-UDP, AES-CBC + HMAC-SHA1-96).
    public static func encrypt(packet: Data, keys: ESPKeys, sequence: inout UInt32) throws -> Data {
        sequence &+= 1
        let iv = try Crypto.randomBytes(16)

        var plain = packet
        let pad = (16 - ((plain.count + 2) % 16)) % 16
        if pad > 0 {
            for i in 1...pad { plain.append(UInt8(i)) }
        }
        plain.append(UInt8(pad))
        plain.append(4)                       // next header: IPv4 (tunnel mode)

        let ciphertext = try Crypto.aesCBCEncrypt(plain, key: keys.outEncKey, iv: iv)
        var esp = Data()
        esp.appendUInt32BE(keys.outSPI)
        esp.appendUInt32BE(sequence)
        esp.append(iv)
        esp.append(ciphertext)
        esp.append(Crypto.hmacSHA1_96(key: keys.outAuthKey, data: esp))
        return esp
    }

    public static func decrypt(packet: Data, keys: ESPKeys) throws -> Data {
        guard packet.count >= 4 + 4 + 16 + 2 + 12 else { throw ESPError.shortPacket }
        guard packet.uint32BE(at: 0) == keys.inSPI else {
            throw ESPError.badSPI
        }
        let icvOffset = packet.count - 12
        let signed = packet.slice(0, icvOffset)
        let receivedICV = packet.slice(icvOffset, 12)
        let expectedICV = Crypto.hmacSHA1_96(key: keys.inAuthKey, data: signed)
        guard receivedICV == expectedICV else { throw ESPError.badICV }

        let iv = packet.slice(8, 16)
        let ciphertext = packet.slice(24, packet.count - 24 - 12)
        let plain = try Crypto.aesCBCDecrypt(ciphertext, key: keys.inEncKey, iv: iv)
        guard plain.count >= 2 else { throw ESPError.badPadding }
        let padLen = Int(plain[plain.startIndex + plain.count - 2])
        let nextHeader = plain[plain.startIndex + plain.count - 1]
        guard padLen + 2 <= plain.count else { throw ESPError.badPadding }
        guard nextHeader == 4 else { throw ESPError.badNextHeader(nextHeader) }
        return plain.slice(0, plain.count - 2 - padLen)
    }
}
