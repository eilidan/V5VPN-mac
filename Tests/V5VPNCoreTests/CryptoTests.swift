import XCTest
@testable import V5VPNCore

extension Data {
    init(hex: String) {
        var bytes: [UInt8] = []
        var i = hex.startIndex
        while i < hex.endIndex {
            let j = hex.index(i, offsetBy: 2, limitedBy: hex.endIndex) ?? hex.endIndex
            bytes.append(UInt8(hex[i..<j], radix: 16) ?? 0)
            i = j
        }
        self.init(bytes)
    }
}

final class CryptoTests: XCTestCase {
    func testPortalAESVector() throws {
        let key = PortalConstants.portalKey
        let iv = PortalConstants.portalIV
        XCTAssertEqual(try Crypto.portalEncrypt("testuser", key: key, iv: iv),
                       "A+bqXo1VglmfMoTgUDadXQ==")
        XCTAssertEqual(try Crypto.portalEncrypt("testpass123", key: key, iv: iv),
                       "KTe7D7Ahou+cCvmcU7l3WQ==")
    }

    func testAESRoundTrip() throws {
        let key = try Crypto.randomBytes(16)
        let iv = try Crypto.randomBytes(16)
        let plain = try Crypto.randomBytes(64)
        let enc = try Crypto.aesCBCEncrypt(plain, key: key, iv: iv)
        XCTAssertEqual(try Crypto.aesCBCDecrypt(enc, key: key, iv: iv), plain)
    }

    func testDiffieHellman() throws {
        let a = try DiffieHellman.generateKeyPair()
        let b = try DiffieHellman.generateKeyPair()
        let sa = try DiffieHellman.sharedSecret(privateExponent: a.privateExponent,
                                                peerPublicValue: b.publicValue)
        let sb = try DiffieHellman.sharedSecret(privateExponent: b.privateExponent,
                                                peerPublicValue: a.publicValue)
        XCTAssertEqual(sa, sb)
        XCTAssertEqual(sa.count, 128)
    }

    func testSmallMontgomery() throws {
        let mont = try Montgomery(modulus: [97])
        XCTAssertEqual(mont.power(base: [5], exponent: BigUInt(10)), [53])
        XCTAssertEqual(mont.power(base: [2], exponent: BigUInt(100)), [16])
    }

    func testMultiLimbMontgomery() throws {
        // n = 2^40 + 7, 3^12345 mod n = 506129277041
        let n1 = BigUInt(bigEndian: Data(hex: "0000010000000007")).limbs
        let m1 = try Montgomery(modulus: n1)
        let out = BigUInt(limbs: m1.power(base: [3], exponent: BigUInt(12345)))
        XCTAssertEqual(out.data(byteCount: 8).hexString, "00000075d7a7e071")
    }

    func testMM1PayloadMatchesCapture() {
        var payloads: [RawPayload] = [PayloadBuilder.ikeSAPayload()]
        payloads.append(contentsOf: PayloadBuilder.clientVendorIDs.map {
            PayloadBuilder.vendorIDPayload($0)
        })
        let encoded = IKEEncoding.chain(payloads)
        let expected = "0d00003c00000001000000010000003001010001000000280101000080010007800e0080800200028004000280030001800b0001000c000400010b350d00000c09002689dfd6b7120d000014afcad71368a1f1c96b8696fc775701000d0000184048b7d56ebce88525e7de7f00d6c2d3800000000d00001490fba3cf65e311f629e71f2603530b870d0000144a131c81070358455c5728f20e95452f0d00001490cb80913ebb696e086381b5ec427b1f0000000d313233344950563400"
        XCTAssertEqual(encoded.hexString, expected)
        XCTAssertEqual(28 + encoded.count, 217)
    }

    func testHandshakeMessageSizes() {
        let nat = PayloadBuilder.natDPayload(address: "192.0.2.3", port: 51076)
        let ke = PayloadBuilder.keyExchangePayload(publicValue: Data(repeating: 1, count: 128))
        let nonce = PayloadBuilder.noncePayload(Data(repeating: 2, count: 32))
        let mm3 = IKEEncoding.chain([ke, nonce, nat, nat])
        XCTAssertEqual(28 + mm3.count, 244)

        // 与 Windows pcap 一致：QM1 IKE 长度 172 = 28 头 + 144 密文。
        // HASH(24) + SA(52, 含 DOI/Situation) + NONCE(24=4+20) + IDci(12, IPV4_ADDR)
        // + IDcr(16, IPV4_ADDR_SUBNET) = 128，补足到 144。
        let sa = PayloadBuilder.espSAPayload(spi: 0x12345678)
        let qmNonce = PayloadBuilder.noncePayload(Data(repeating: 3, count: 20))
        let idci = PayloadBuilder.identificationPayload(type: .ipv4, protocolID: 0, port: 0,
                                                       data: Data(IPv4.parse("1.1.64.118")))
        let idcr = PayloadBuilder.trafficSelectorPayload(address: "0.0.0.0", prefix: 0)
        let hash = PayloadBuilder.hashPayload(Data(repeating: 0, count: 20))
        let inner = IKEEncoding.chain([hash, sa, qmNonce, idci, idcr])
        XCTAssertEqual(inner.count, 128)
        XCTAssertEqual(28 + IKEEncoding.pad16Length(inner.count), 172)
    }

    func testIntegrationXMLParsing() throws {
        let xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <INTERGRATION_INFO>
          <SESSION id="ABC,123" sid_name="VSG_SESSIONID"/>
          <RESOURCE_LIST><NC_RESOURCE name="nc"><IKE version="v1">
            <SERVER ip="10.0.0.1" port="1194" id-type="ipv4" id="10.0.0.1"/>
            <CLIENT port="500" id-type="key_id" id="ABC,123"/>
            <PSK key="0123456789abcdef"/>
            <ISAKMP-SA><PROPOSAL><TRANSFORMS>
              <TRANSFORM life-time="68400" enc="aes128" hash="sha1" dh="g2" auth="psk"/>
            </TRANSFORMS></PROPOSAL></ISAKMP-SA>
            <IPSEC-SA><PROPOSAL><TRANSFORMS>
              <TRANSFORM life-time="61200" enc="aes128" hash="sha1" dh="g2" auth="psk"/>
            </TRANSFORMS></PROPOSAL></IPSEC-SA>
          </IKE>
          <PRIVATE-IP ip="1.1.64.118" subnet="255.255.255.255"/>
          <TUNNEL tunnel-name="单地址" status="1" family="4"><EXTENSIONS>
            <SECURED-ROUTE><ROUTE addr="10.0.1.15/32"/></SECURED-ROUTE>
            <SECURED-ROUTES name="单地址"></SECURED-ROUTES>
            <SM1-MAGIC magic="0"/>
          </EXTENSIONS></TUNNEL>
          <TUNNEL tunnel-name="组网段" status="1" family="4"><EXTENSIONS>
            <SECURED-ROUTE></SECURED-ROUTE>
            <SECURED-ROUTES name="组网段"><ROUTE addr="10.0.2.0/24" exclude=""/></SECURED-ROUTES>
            <SM1-MAGIC magic="0"/>
          </EXTENSIONS></TUNNEL>
          </NC_RESOURCE>
          <WEB_RESOURCE name="官网" icon="web.gif" protocol="http" display="1"
            addr="10.0.3.10" port="80" uri="Lw=="/>
          <WEB_RESOURCE name="隐藏项" protocol="http" display="0"
            addr="10.0.3.11" port="8080" uri=""/>
          <TCPUDP_RESOURCE name="网络报销" protocol="http" display="1" port="8080"
            http_url="aHR0cDovLzEwLjAuMy4xMjo4MDgw">
            <TCPUDP_IP addr="10.0.3.12-10.0.3.12"/>
          </TCPUDP_RESOURCE>
          </RESOURCE_LIST>
          <DNS_INFO><DOMAIN_HOST dnssrv="114.114.114.114"/></DNS_INFO>
        </INTERGRATION_INFO>
        """
        let p = try IntegrationXML.parse(data: Data(xml.utf8), portalHost: "vpn.example.com",
                                         portalPort: 8899, username: "testuser")
        XCTAssertEqual(p.sessionID, "ABC,123")
        XCTAssertEqual(p.vip, "1.1.64.118")
        XCTAssertEqual(p.psk, "0123456789abcdef")
        XCTAssertEqual(p.routes, ["10.0.1.15/32", "10.0.2.0/24"])
        XCTAssertEqual(p.addrRuleNames, ["组网段"])
        XCTAssertEqual(p.dns, ["114.114.114.114"])
        XCTAssertEqual(p.webResources?.map { $0.name }, ["官网", "网络报销"])
        XCTAssertEqual(p.webResources?.map { $0.url },
                       ["http://10.0.3.10/", "http://10.0.3.12:8080"])
    }

    func testServiceOrderParsing() {
        let text = """
        An asterisk (*) denotes that a network service is disabled.
        (1) 公司内网
        (Hardware Port: USB 10/100/1000 LAN, Device: en10)

        (2) Wi-Fi
        (Hardware Port: Wi-Fi, Device: en0)
        """
        let services = RouteManager.parseServices(text)
        XCTAssertEqual(services.count, 2)
        XCTAssertEqual(services[0].name, "公司内网")
        XCTAssertEqual(services[0].device, "en10")
        XCTAssertEqual(services[1].name, "Wi-Fi")
        XCTAssertEqual(services[1].device, "en0")
    }

    func testMontgomeryLimbSizes() throws {
        let cases: [(Int, String, String)] = [
            (127, "80000000000000000000000000000033", "07515ddf947de864cd239fba7855b8bc"),
            (255, "8000000000000000000000000000000000000000000000000000000000000033",
             "58a7b4e8cf80fab7bd15d22e0005fb4c37d225f0e670128e28be95501c0291be"),
            (511, "80000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000033",
             "7c65feebbc66beab2ff9887cc76751e4f921126ffaecb9afd02c7d05d6215d015954519340d88dda4c208e15f994c837840af32a09ded4cdcad6ffeeffeb5d39"),
            (1023, "8000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000033",
             "4ca0cd945a718c06efabe6c0410c0fb9dd8dda09a70ae51ce12c3d308f3fe82152bcd4a9441e6e00ede1b32f1d5a8b1e3a0a7125c304e4fdce951ebf2863905646e459313eac83ba02bac8730dfe1f6c380913fe243053897da1ad81c86b9d6e9b5efe44f222992bfdd9ec3aca325e287d37c779301e72205dd30fe121025c51"),
        ]
        for (bits, nHex, expected) in cases {
            let n = BigUInt(bigEndian: Data(hex: nHex)).limbs
            let m = try Montgomery(modulus: n)
            let out = BigUInt(limbs: m.power(base: [3], exponent: BigUInt(12345)))
            let bytes = (bits + 7) / 8
            XCTAssertEqual(out.data(byteCount: bytes).hexString, expected, "bits \(bits)")
        }
    }

    func testMontgomeryMatchesPython() throws {
        let xHex = "123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0"
        let expected = "8d1b17fcad5b8680ae9255ad9d2b83484362395c91e31c555bcc7a80a78246928453b0882676ae234eea9fcfb38d549027ebce51869b89f1775a9dc2d8850737e26ae7867af67fabe55e2280382a31729c3ddc0fb03da21b753d5579e4318ac289198df7962784527075531898a625b47f758cf5160d9784c510be5f67dfb0a2"
        let x = BigUInt(bigEndian: Data(hex: xHex))
        XCTAssertEqual(x.data(byteCount: 32).hexString, xHex)
        let mont = try Montgomery(modulus: DiffieHellman.group2Prime.limbs)
        let out = mont.power(base: [2], exponent: x)
        XCTAssertEqual(BigUInt(limbs: out).data(byteCount: 128).hexString, expected)
    }

    func testAddrRuleSizes() {
        let two: [(String, String)] = [("192.0.2.0", "255.255.255.0"),
                                       ("192.0.2.136", "255.255.255.255")]
        XCTAssertEqual(PayloadBuilder.AddressRule(vip: "1.1.64.118", addrs: two,
                                                  names: ["招采平台"]).messageLength, 108)
        XCTAssertEqual(PayloadBuilder.AddressRule(vip: "1.1.64.118", addrs: two,
                                                  names: ["招采平台", "电子档案"]).messageLength, 124)
    }
}
