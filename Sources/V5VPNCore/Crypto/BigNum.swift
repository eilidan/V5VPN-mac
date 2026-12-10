import Foundation

/// Minimal fixed-width unsigned integer arithmetic used for MODP Diffie-Hellman.
/// Limbs are little-endian 32-bit words.
public struct BigUInt: Equatable {
    public var limbs: [UInt32]

    public init(limbs: [UInt32]) {
        var l = limbs
        while l.count > 1 && l.last == 0 { l.removeLast() }
        self.limbs = l.isEmpty ? [0] : l
    }

    public init(_ value: UInt32) {
        self.limbs = [value]
    }

    public init(bigEndian data: Data) {
        var limbs: [UInt32] = []
        var end = data.count
        while end > 0 {
            let start = max(0, end - 4)
            var word: UInt32 = 0
            for b in data[data.startIndex + start ..< data.startIndex + end] {
                word = (word << 8) | UInt32(b)
            }
            let byteCount = end - start
            if byteCount < 4 { word <<= UInt32((4 - byteCount) * 8) }
            limbs.append(word)
            end = start
        }
        self.init(limbs: limbs)
    }

    public func data(byteCount: Int) -> Data {
        var out = Data(repeating: 0, count: byteCount)
        for (idx, limb) in limbs.enumerated() {
            let base = idx * 4
            for b in 0..<4 {
                let byte = UInt8((limb >> UInt32((3 - b) * 8)) & 0xff)
                let pos = byteCount - 1 - (base + (3 - b))
                if pos >= 0 && pos < byteCount {
                    out[out.startIndex + pos] = byte
                }
            }
        }
        return out
    }

    public var isZero: Bool { limbs.count == 1 && limbs[0] == 0 }

    public var bitWidth: Int {
        guard let last = limbs.last, last != 0 else { return 0 }
        return (limbs.count - 1) * 32 + (32 - last.leadingZeroBitCount)
    }

    public func bit(_ index: Int) -> Bool {
        let word = index / 32
        guard word < limbs.count else { return false }
        return (limbs[word] >> UInt32(index % 32)) & 1 == 1
    }
}

public enum BigNumError: Error, CustomStringConvertible {
    case modulusMustBeOdd
    case emptyModulus

    public var description: String {
        switch self {
        case .modulusMustBeOdd: return "Montgomery modulus must be odd"
        case .emptyModulus: return "empty modulus"
        }
    }
}

/// Montgomery arithmetic modulo an odd modulus of a fixed number of 32-bit limbs.
public struct Montgomery {
    public let modulus: [UInt32]
    public let n0inv: UInt32
    public let r2: [UInt32]
    public let one: [UInt32]

    public init(modulus: [UInt32]) throws {
        guard !modulus.isEmpty else { throw BigNumError.emptyModulus }
        guard modulus[0] & 1 == 1 else { throw BigNumError.modulusMustBeOdd }
        self.modulus = modulus

        var inv: UInt32 = 1
        for _ in 0..<5 {
            inv = inv &* (2 &- modulus[0] &* inv)
        }
        self.n0inv = 0 &- inv

        // R = 2^(32k), R2 = R^2 mod n
        var x = [UInt32](repeating: 0, count: modulus.count)
        x[0] = 1
        for _ in 0..<(64 * modulus.count) {
            x = Self.addMod(x, x, modulus)
        }
        self.r2 = x

        var oneLimbs = [UInt32](repeating: 0, count: modulus.count)
        oneLimbs[0] = 1
        self.one = Self.montMul(oneLimbs, x, modulus, self.n0inv)
    }

    // MARK: - helpers

    static func compare(_ a: [UInt32], _ b: [UInt32]) -> Int {
        let n = max(a.count, b.count)
        var i = n - 1
        while i >= 0 {
            let av = i < a.count ? a[i] : 0
            let bv = i < b.count ? b[i] : 0
            if av != bv { return av < bv ? -1 : 1 }
            if i == 0 { break }
            i -= 1
        }
        return 0
    }

    static func subtract(_ a: [UInt32], _ b: [UInt32]) -> [UInt32] {
        var r = [UInt32](repeating: 0, count: a.count)
        var borrow: Int64 = 0
        for i in 0..<a.count {
            let bv = i < b.count ? Int64(b[i]) : 0
            var v = Int64(a[i]) - bv - borrow
            if v < 0 {
                v += 0x1_0000_0000
                borrow = 1
            } else {
                borrow = 0
            }
            r[i] = UInt32(v)
        }
        return r
    }

    static func addMod(_ a: [UInt32], _ b: [UInt32], _ n: [UInt32]) -> [UInt32] {
        let k = n.count
        var r = [UInt32](repeating: 0, count: k + 1)
        var carry: UInt64 = 0
        for i in 0..<k {
            let av = i < a.count ? UInt64(a[i]) : 0
            let bv = i < b.count ? UInt64(b[i]) : 0
            let s = av + bv + carry
            r[i] = UInt32(s & 0xffff_ffff)
            carry = s >> 32
        }
        r[k] = UInt32(carry)
        let low = Array(r[0..<k])
        if r[k] != 0 || compare(low, n) >= 0 {
            return subtract(low, n)
        }
        return low
    }

    static func montMul(_ a: [UInt32], _ b: [UInt32], _ n: [UInt32], _ n0inv: UInt32) -> [UInt32] {
        let k = n.count
        var t = [UInt32](repeating: 0, count: k + 2)

        for i in 0..<k {
            var carry: UInt64 = 0
            let bi = UInt64(b[i])
            for j in 0..<k {
                let uv = UInt64(t[j]) + UInt64(a[j]) * bi + carry
                t[j] = UInt32(uv & 0xffff_ffff)
                carry = uv >> 32
            }
            var uv = UInt64(t[k]) + carry
            t[k] = UInt32(uv & 0xffff_ffff)
            t[k + 1] = UInt32(uv >> 32)

            let m = UInt32(truncatingIfNeeded: UInt64(t[0]) &* UInt64(n0inv))
            uv = UInt64(t[0]) + UInt64(m) * UInt64(n[0])
            carry = uv >> 32
            if k > 1 {
                for j in 1..<k {
                    uv = UInt64(t[j]) + UInt64(m) * UInt64(n[j]) + carry
                    t[j - 1] = UInt32(uv & 0xffff_ffff)
                    carry = uv >> 32
                }
            }
            uv = UInt64(t[k]) + carry
            t[k - 1] = UInt32(uv & 0xffff_ffff)
            t[k] = t[k + 1] + UInt32(uv >> 32)
            t[k + 1] = 0
        }

        var r = Array(t[0..<k])
        if t[k] != 0 {
            r = subtract(r, n)
        } else if compare(r, n) >= 0 {
            r = subtract(r, n)
        }
        return r
    }

    // MARK: - public API

    public func toMontgomery(_ a: [UInt32]) -> [UInt32] {
        var reduced = Array(a.prefix(modulus.count))
        if reduced.count < modulus.count {
            reduced += [UInt32](repeating: 0, count: modulus.count - reduced.count)
        }
        while Self.compare(reduced, modulus) >= 0 {
            reduced = Self.subtract(reduced, modulus)
        }
        return Self.montMul(reduced, r2, modulus, n0inv)
    }

    public func fromMontgomery(_ a: [UInt32]) -> [UInt32] {
        var oneLimbs = [UInt32](repeating: 0, count: modulus.count)
        oneLimbs[0] = 1
        return Self.montMul(a, oneLimbs, modulus, n0inv)
    }

    public func power(base: [UInt32], exponent: BigUInt) -> [UInt32] {
        var result = one
        let b = toMontgomery(base)
        let bits = exponent.bitWidth
        if bits == 0 { return fromMontgomery(one) }
        var i = bits - 1
        while i >= 0 {
            result = Self.montMul(result, result, modulus, n0inv)
            if exponent.bit(i) {
                result = Self.montMul(result, b, modulus, n0inv)
            }
            i -= 1
        }
        return fromMontgomery(result)
    }
}

public enum DiffieHellman {
    /// RFC 2409 group 2 (1024-bit MODP), generator 2.
    /// Limbs are little-endian 32-bit words.
    public static let group2Prime = BigUInt(limbs: [
        0xffffffff, 0xffffffff, 0xece65381, 0x49286651,
        0x7c4b1fe6, 0xae9f2411, 0x5a899fa5, 0xee386bfb,
        0xf406b7ed, 0x0bff5cb6, 0xa637ed6b, 0xf44c42e9,
        0x625e7ec6, 0xe485b576, 0x6d51c245, 0x4fe1356d,
        0xf25f1437, 0x302b0a6d, 0xcd3a431b, 0xef9519b3,
        0x8e3404dd, 0x514a0879, 0x3b139b22, 0x020bbea6,
        0x8a67cc74, 0x29024e08, 0x80dc1cd1, 0xc4c6628b,
        0x2168c234, 0xc90fdaa2, 0xffffffff, 0xffffffff,
    ])

    public static let generator = BigUInt(limbs: [2])

    public struct KeyPair {
        public let privateExponent: BigUInt
        public let publicValue: Data        // 128 bytes, big endian
    }

    public static func generateKeyPair() throws -> KeyPair {
        var priv = try Crypto.randomBytes(32)
        priv[priv.startIndex] |= 0x80
        let exponent = BigUInt(bigEndian: priv)
        let mont = try Montgomery(modulus: group2Prime.limbs)
        let pub = mont.power(base: generator.limbs, exponent: exponent)
        return KeyPair(privateExponent: exponent,
                       publicValue: BigUInt(limbs: pub).data(byteCount: 128))
    }

    public static func sharedSecret(privateExponent: BigUInt,
                                    peerPublicValue: Data) throws -> Data {
        let peer = BigUInt(bigEndian: peerPublicValue)
        let mont = try Montgomery(modulus: group2Prime.limbs)
        guard !peer.isZero,
              Montgomery.compare(peer.limbs, group2Prime.limbs) < 0 else {
            throw CryptoError.invalidDHValue
        }
        let shared = mont.power(base: peer.limbs, exponent: privateExponent)
        return BigUInt(limbs: shared).data(byteCount: 128)
    }
}
