// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "vpnswitch",
    platforms: [.macOS(.v13)],
    targets: [
        .target(name: "CGuard"),
        .executableTarget(name: "vpnswitch-guard", dependencies: ["CGuard"]),
        .target(name: "VPNSwitchCore", dependencies: ["CGuard"],
                linkerSettings: [.linkedFramework("SystemConfiguration")]),
        .executableTarget(name: "vpnswitch", dependencies: ["VPNSwitchCore"]),
        .testTarget(name: "VPNSwitchCoreTests", dependencies: ["VPNSwitchCore"]),
    ]
)
