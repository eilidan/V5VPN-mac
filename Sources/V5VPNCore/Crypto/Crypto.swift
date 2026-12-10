import Foundation
import CommonCrypto
import Security

public enum CryptoError: Error, CustomStringConvertible {
    case aesFailed(Int32)
    case randomFailed(Int32)
    case invalidKeyLength(Int)
    case invalidDHValue

    public var description: String {
        switch self {
        case .aesFailed(let s): return "AES operation failed (CCCrypt status \(s))"
        case .randomFailed(let s): return "SecRandomCopyBytes failed (\(s))"
        case .invalidKeyLength(let n): return "invalid key length \(n)"
        case .invalidDHValue: return "invalid Diffie-Hellman public value"
        }
    }
}

public enum Crypto {
    // MARK: - Random

    public static func randomBytes(_ count: Int) throws -> Data {
        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { raw -> Int32 in
            guard let p = raw.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, count, p)
        }
        guard status == errSecSuccess else { throw CryptoError.randomFailed(status) }
        return data
    }

    public static func randomUInt32() throws -> UInt32 {
        let d = try randomBytes(4)
        return d.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }.bigEndian
    }

    // MARK: - AES-CBC

    /// Raw AES-CBC (no padding added or removed). `data` must be a multiple of 16 bytes.
    public static func aesCBCEncrypt(_ data: Data, key: Data, iv: Data) throws -> Data {
        guard key.count == 16 || key.count == 24 || key.count == 32 else {
            throw CryptoError.invalidKeyLength(key.count)
        }
        guard iv.count == kCCBlockSizeAES128 else { throw CryptoError.invalidKeyLength(iv.count) }
        guard data.count % kCCBlockSizeAES128 == 0 else {
            throw CryptoError.aesFailed(Int32(kCCAlignmentError))
        }

        var out = Data(count: data.count + kCCBlockSizeAES128)
        var outLen = 0
        let outCapacity = out.count
        let status = out.withUnsafeMutableBytes { outRaw -> Int32 in
            data.withUnsafeBytes { inRaw -> Int32 in
                key.withUnsafeBytes { keyRaw -> Int32 in
                    iv.withUnsafeBytes { ivRaw -> Int32 in
                        CCCrypt(CCOperation(kCCEncrypt),
                                CCAlgorithm(kCCAlgorithmAES),
                                CCOptions(0),
                                keyRaw.baseAddress, key.count,
                                ivRaw.baseAddress,
                                inRaw.baseAddress, data.count,
                                outRaw.baseAddress, outCapacity,
                                &outLen)
                    }
                }
            }
        }
        guard status == kCCSuccess else { throw CryptoError.aesFailed(status) }
        out.count = outLen
        return out
    }

    public static func aesCBCDecrypt(_ data: Data, key: Data, iv: Data) throws -> Data {
        guard key.count == 16 || key.count == 24 || key.count == 32 else {
            throw CryptoError.invalidKeyLength(key.count)
        }
        guard iv.count == kCCBlockSizeAES128 else { throw CryptoError.invalidKeyLength(iv.count) }
        guard data.count % kCCBlockSizeAES128 == 0 else {
            throw CryptoError.aesFailed(Int32(kCCAlignmentError))
        }

        var out = Data(count: data.count + kCCBlockSizeAES128)
        var outLen = 0
        let outCapacity = out.count
        let status = out.withUnsafeMutableBytes { outRaw -> Int32 in
            data.withUnsafeBytes { inRaw -> Int32 in
                key.withUnsafeBytes { keyRaw -> Int32 in
                    iv.withUnsafeBytes { ivRaw -> Int32 in
                        CCCrypt(CCOperation(kCCDecrypt),
                                CCAlgorithm(kCCAlgorithmAES),
                                CCOptions(0),
                                keyRaw.baseAddress, key.count,
                                ivRaw.baseAddress,
                                inRaw.baseAddress, data.count,
                                outRaw.baseAddress, outCapacity,
                                &outLen)
                    }
                }
            }
        }
        guard status == kCCSuccess else { throw CryptoError.aesFailed(status) }
        out.count = outLen
        return out
    }

    /// AES-128-CBC + PKCS#7 + Base64, as used by the V5VPN portal login body.
    public static func portalEncrypt(_ plaintext: String, key: Data, iv: Data) throws -> String {
        let input = Data(plaintext.utf8)
        var out = Data(count: input.count + kCCBlockSizeAES128)
        var outLen = 0
        let outCapacity = out.count
        let status = out.withUnsafeMutableBytes { outRaw -> Int32 in
            input.withUnsafeBytes { inRaw -> Int32 in
                key.withUnsafeBytes { keyRaw -> Int32 in
                    iv.withUnsafeBytes { ivRaw -> Int32 in
                        CCCrypt(CCOperation(kCCEncrypt),
                                CCAlgorithm(kCCAlgorithmAES),
                                CCOptions(kCCOptionPKCS7Padding),
                                keyRaw.baseAddress, key.count,
                                ivRaw.baseAddress,
                                inRaw.baseAddress, input.count,
                                outRaw.baseAddress, outCapacity,
                                &outLen)
                    }
                }
            }
        }
        guard status == kCCSuccess else { throw CryptoError.aesFailed(status) }
        out.count = outLen
        return out.base64EncodedString()
    }

    // MARK: - SHA1 / HMAC-SHA1

    public static func sha1(_ data: Data) -> Data {
        var digest = Data(count: Int(CC_SHA1_DIGEST_LENGTH))
        digest.withUnsafeMutableBytes { out in
            data.withUnsafeBytes { inp in
                _ = CC_SHA1(inp.baseAddress, CC_LONG(data.count),
                            out.bindMemory(to: UInt8.self).baseAddress)
            }
        }
        return digest
    }

    public static func hmacSHA1(key: Data, data: Data) -> Data {
        var mac = Data(count: Int(CC_SHA1_DIGEST_LENGTH))
        mac.withUnsafeMutableBytes { out in
            key.withUnsafeBytes { keyRaw in
                data.withUnsafeBytes { dataRaw in
                    CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA1),
                           keyRaw.baseAddress, key.count,
                           dataRaw.baseAddress, data.count,
                           out.baseAddress)
                }
            }
        }
        return mac
    }

    /// RFC 2409 Appendix B expansion, matching strongSwan's prf+ (counter == false).
    /// K1 = prf(key, seed), K2 = prf(key, K1 | seed), ...
    public static func prfPlus(key: Data, seed: Data, length: Int) -> Data {
        var out = Data()
        var previous = Data()
        while out.count < length {
            var input = Data()
            input.append(previous)
            input.append(seed)
            previous = hmacSHA1(key: key, data: input)
            out.append(previous)
        }
        return out.prefix(length)
    }

    public static func hmacSHA1_96(key: Data, data: Data) -> Data {
        hmacSHA1(key: key, data: data).prefix(12)
    }
}

// MARK: - Data helpers

public extension Data {
    mutating func appendUInt8(_ v: UInt8) { append(v) }

    mutating func appendUInt16BE(_ v: UInt16) {
        append(UInt8((v >> 8) & 0xff))
        append(UInt8(v & 0xff))
    }

    mutating func appendUInt32BE(_ v: UInt32) {
        append(UInt8((v >> 24) & 0xff))
        append(UInt8((v >> 16) & 0xff))
        append(UInt8((v >> 8) & 0xff))
        append(UInt8(v & 0xff))
    }

    func uint16BE(at offset: Int) -> UInt16? {
        guard offset >= 0, offset + 2 <= count else { return nil }
        let b0 = UInt16(self[startIndex + offset])
        let b1 = UInt16(self[startIndex + offset + 1])
        return (b0 << 8) | b1
    }

    func uint32BE(at offset: Int) -> UInt32? {
        guard offset >= 0, offset + 4 <= count else { return nil }
        let b0 = UInt32(self[startIndex + offset])
        let b1 = UInt32(self[startIndex + offset + 1])
        let b2 = UInt32(self[startIndex + offset + 2])
        let b3 = UInt32(self[startIndex + offset + 3])
        return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
    }

    func slice(_ offset: Int, _ length: Int) -> Data {
        guard offset >= 0, length >= 0, offset + length <= count else { return Data() }
        let start = startIndex + offset
        return Data(self[start..<(start + length)])
    }

    var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }
}
