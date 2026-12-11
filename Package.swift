// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "V5VPN",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "v5vpn", targets: ["v5vpn"]),
        .library(name: "V5VPNCore", targets: ["V5VPNCore"]),
    ],
    targets: [
        .target(name: "CUtun"),
        .target(
            name: "V5VPNCore",
            dependencies: ["CUtun"],
            linkerSettings: [
                .linkedFramework("Security"),
                .linkedFramework("Network"),
                .linkedFramework("WebKit"),
                .linkedFramework("AppKit"),
            ]
        ),
        .executableTarget(
            name: "v5vpn",
            dependencies: ["V5VPNCore"]
        ),
        .executableTarget(
            name: "v5vpn-helper"
        ),
        .executableTarget(
            name: "V5VPNGui",
            dependencies: ["V5VPNCore"]
        ),
        .testTarget(
            name: "V5VPNCoreTests",
            dependencies: ["V5VPNCore"]
        ),
    ]
)
