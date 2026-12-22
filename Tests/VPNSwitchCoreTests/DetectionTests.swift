import XCTest
@testable import VPNSwitchCore

final class DetectionTests: XCTestCase {
    private var root = ""

    override func setUpWithError() throws {
        root = NSTemporaryDirectory() + "vpnswitch-tests-\(UUID().uuidString)"
    }

    override func tearDownWithError() throws { try? FileManager.default.removeItem(atPath: root) }

    private func bundle(_ path: String, _ info: [String: Any], flat: Bool = false) throws {
        let folder = "\(root)/\(path)" + (flat ? "" : "/Contents")
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        try (info as NSDictionary).write(to: URL(fileURLWithPath: "\(folder)/Info.plist"))
    }

    func testRecognisesClients() throws {
        let tunnel = ["NSExtension": ["NSExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel"]]
        try bundle("Foo.app/Contents/PlugIns/T.appex", tunnel)
        try bundle("Foo.app/Contents/PlugIns/W.appex", ["NSExtension": ["NSExtensionPointIdentifier": "com.apple.widgetkit-extension"]])
        try bundle("Pad.app/Wrapper/Pad.app", [:], flat: true)
        try bundle("ios/Pad.app/PlugIns/T.appex", tunnel, flat: true)
        try bundle("se/com.x.net.systemextension", ["NetworkExtension": ["NEProviderClasses": ["com.apple.networkextension.packet-tunnel": "P"]]])
        try bundle("se/com.x.dns.systemextension", ["NetworkExtension": ["NEProviderClasses": ["com.apple.networkextension.dns-proxy": "P"]]])
        try bundle("Browser.app", [:])
        let catalog = ClientCatalog(allowed: ["\(root)/Custom.app/", "/opt/mine/client"])

        func role(_ path: String, _ uid: uid_t = 501) -> ClientRole? { catalog.role(of: path, uid: uid) }
        XCTAssertEqual(role("\(root)/Foo.app/Contents/PlugIns/T.appex/Contents/MacOS/T"), .tunnel(startsOnConnect: true))
        XCTAssertEqual(role("\(root)/Foo.app/Contents/MacOS/Foo"), .app)
        XCTAssertEqual(role("\(root)/Foo.app/Contents/PlugIns/W.appex/Contents/MacOS/W"), .app)
        XCTAssertEqual(role("\(root)/ios/Pad.app/PlugIns/T.appex/T"), .tunnel(startsOnConnect: true))
        XCTAssertEqual(role("\(root)/se/com.x.net.systemextension/Contents/MacOS/x", 0), .tunnel(startsOnConnect: false))
        XCTAssertNil(role("\(root)/se/com.x.dns.systemextension/Contents/MacOS/x", 0))
        XCTAssertNil(role("\(root)/Browser.app/Contents/MacOS/Browser"))
        XCTAssertEqual(role("\(root)/Custom.app/Contents/MacOS/c"), .app)
        XCTAssertEqual(role("/opt/mine/client"), .tunnel(startsOnConnect: false))
        XCTAssertNil(role("/opt/mine/client2"))
        XCTAssertEqual(role("/opt/homebrew/sbin/openvpn", 0), .tunnel(startsOnConnect: true))
        XCTAssertEqual(role("/usr/sbin/racoon", 0), .tunnel(startsOnConnect: true))
        XCTAssertEqual(role("/Library/Application Support/Hiddify/AdminBgService/Hiddify.app/Contents/MacOS/Hiddify", 0),
                       .tunnel(startsOnConnect: false))
        XCTAssertEqual(role("/Applications/Hiddify.app/Contents/Helpers/Hiddify Core.app/Contents/MacOS/Hiddify"), .app)
        for other in ["/usr/libexec/nesessionmanager", "/usr/libexec/sharingd", "/usr/sbin/mDNSResponder",
                      "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                      "/Applications/Telegram.app/Contents/MacOS/Telegram", "/usr/bin/curl", "/opt/homebrew/bin/node"] {
            XCTAssertNil(role(other), other)
        }
    }

    func testFindsAppsByName() throws {
        for name in ["Google Chrome", "Chromium", "Firefox", "Firefox Nightly"] { try bundle("\(name).app", [:]) }
        let find = { try Apps.find($0, in: [self.root]) }
        XCTAssertEqual(try find("google chrome"), "\(root)/Google Chrome.app")
        XCTAssertEqual(try find("Chrome"), "\(root)/Google Chrome.app")
        XCTAssertEqual(try find("firefox.app"), "\(root)/Firefox.app")
        XCTAssertThrowsError(try find("chrom"))  // two of them
        XCTAssertThrowsError(try find("safari"))
        XCTAssertThrowsError(try Apps.find("\(root)/Missing.app"))
    }

    func testRefusesAppsItCannotCover() throws {
        try bundle("Own.app", ["CFBundleIdentifier": "org.example.own", "CFBundleExecutable": "own"])
        try FileManager.default.createDirectory(atPath: "\(root)/Own.app/Contents/MacOS", withIntermediateDirectories: true)
        XCTAssertThrowsError(try Apps.program(of: "\(root)/Own.app"))  // the program is missing
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: "\(root)/Own.app/Contents/MacOS/own")
        XCTAssertEqual(try Apps.program(of: "\(root)/Own.app"), "\(root)/Own.app/Contents/MacOS/own")
        XCTAssertThrowsError(try Apps.program(of: "/Applications/Safari.app"))
    }

    func testNoticesAppsOutsideTheGroup() {
        let app = "/Applications/B.app"
        func process(_ pid: pid_t, _ path: String, guarded: Bool) -> ProcessEntry {
            ProcessEntry(pid: pid, uid: 501, started: 1, path: path, gid: guarded ? Apps.guardGroup : 20)
        }
        let main = "\(app)/Contents/MacOS/B"
        let webKit = process(9, "/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking", guarded: false)
        func uncovered(_ processes: [ProcessEntry], owner: pid_t = 0) -> [String] {
            Apps.uncovered([app], among: processes) { _ in owner }
        }
        XCTAssertEqual(uncovered([]), [])
        XCTAssertEqual(uncovered([process(1, main, guarded: true), process(2, "/Applications/Bee.app/Contents/MacOS/B", guarded: false)]), [])
        XCTAssertEqual(uncovered([process(1, main, guarded: false)]), [app])
        XCTAssertEqual(uncovered([process(1, main, guarded: true), process(2, "\(app)/Contents/Helpers/H", guarded: false)]), [app])
        XCTAssertEqual(uncovered([process(1, main, guarded: true), webKit], owner: 5), [])
        XCTAssertEqual(uncovered([process(1, main, guarded: true), webKit], owner: 1), [app])
    }

    func testFindsADNSProxy() throws {
        try bundle("se/com.x.dns.systemextension", ["CFBundleDisplayName": "X Proxy", "NetworkExtension": ["NEProviderClasses": ["com.apple.networkextension.dns-proxy": "P"]]])
        try bundle("se/com.x.net.systemextension", ["NetworkExtension": ["NEProviderClasses": ["com.apple.networkextension.packet-tunnel": "P"]]])
        func process(_ name: String) -> ProcessEntry {
            ProcessEntry(pid: 1, uid: 0, started: 1, path: "\(root)/se/\(name).systemextension/Contents/MacOS/x")
        }
        XCTAssertNil(ClientCatalog.lookupRelay(among: [process("com.x.net")]))
        XCTAssertEqual(ClientCatalog.lookupRelay(among: [process("com.x.net"), process("com.x.dns")]), "X Proxy")
    }

    func testDisplayName() {
        XCTAssertEqual(ClientCatalog.displayName(of: "/Library/Application Support/Hiddify/AdminBgService/Hiddify.app/Contents/MacOS/Hiddify"), "Hiddify")
        XCTAssertEqual(ClientCatalog.displayName(of: "/opt/homebrew/sbin/openvpn"), "openvpn")
    }

    func testTunnelCountsOnlyWhenMostTrafficUsesIt() {
        XCTAssertEqual(Network.activeTunnel(routes: ["utun4", "utun4", "en0"]), "utun4")
        XCTAssertNil(Network.activeTunnel(routes: ["utun4", "en0", "en0"]))
        XCTAssertNil(Network.activeTunnel(routes: ["en0", nil, "ppp0"]))
        XCTAssertNil(Network.activeTunnel(routes: [nil, nil, nil]))
        XCTAssertEqual(Network.activeTunnel(routes: ["ipsec0", "ipsec0"]), "ipsec0")
        XCTAssertTrue(Network.isTunnel("utun10"))
        for name in ["en0", "utun", "utunx", "ppp0", "bridge0", "lo0"] { XCTAssertFalse(Network.isTunnel(name)) }
    }

    func testAsksTheKernelForRoutes() {
        XCTAssertEqual(Network.routeInterfaces(to: ["127.0.0.1"]), ["lo0"])
    }

    func testPrivateAddresses() {
        for address in ["10.0.0.1", "172.16.0.1", "172.31.9.9", "192.168.1.1", "169.254.1.1", "fe80::1", "fd00::1"] {
            XCTAssertTrue(Network.isPrivate(address), address)
        }
        for address in ["8.8.8.8", "172.32.0.1", "11.0.0.1", "2606:4700::1111"] { XCTAssertFalse(Network.isPrivate(address), address) }
    }

    /// Opens real sockets in this process, on this Mac's own address, and
    /// checks that the kernel's description of them is read correctly.
    func testReadsSocketsOfAClient() throws {
        let interface = try XCTUnwrap(Network.physicalInterface())
        let address = try XCTUnwrap(interface.addresses.first { !$0.contains(":") })
        func bound(_ type: Int32) -> (Int32, UInt16) {
            let fd = socket(AF_INET, type, 0)
            var name = sockaddr_in()
            name.sin_len = 16
            name.sin_family = sa_family_t(AF_INET)
            inet_pton(AF_INET, address, &name.sin_addr)
            var size = socklen_t(16)
            withUnsafeMutablePointer(to: &name) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    XCTAssertEqual(Darwin.bind(fd, $0, 16), 0)
                    XCTAssertEqual(getsockname(fd, $0, &size), 0)
                }
            }
            return (fd, UInt16(bigEndian: name.sin_port))
        }
        let (listener, serverPort) = bound(SOCK_STREAM)
        listen(listener, 1)
        let (client, clientPort) = bound(SOCK_STREAM)
        let (udp, udpPort) = bound(SOCK_DGRAM)
        defer { [listener, client, udp].forEach { close($0) } }
        var server = sockaddr_in()
        server.sin_len = 16
        server.sin_family = sa_family_t(AF_INET)
        server.sin_port = serverPort.bigEndian
        inet_pton(AF_INET, address, &server.sin_addr)
        withUnsafePointer(to: &server) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { XCTAssertEqual(connect(client, $0, 16), 0) }
        }

        let me = try XCTUnwrap(Processes.entry(getpid()))
        XCTAssertEqual(me.uid, getuid())
        XCTAssertEqual(me.gid, getegid())
        XCTAssertTrue(Processes.all().contains(me))
        let remote = RemoteEndpoint(address: address, isIPv6: false, port: serverPort)

        let app = Exceptions.needed(by: me, role: .app, tunnelAddresses: [])
        XCTAssertTrue(app.contains(ClientException(uid: me.uid, transport: .tcp, localPort: clientPort, remote: remote)))
        XCTAssertTrue(app.contains(ClientException(uid: me.uid, transport: .udp, localPort: udpPort, remote: nil)))
        XCTAssertFalse(app.contains { $0.transport == .tcp && $0.localPort == nil })

        let tunnel = Exceptions.needed(by: me, role: .tunnel(startsOnConnect: true), tunnelAddresses: [])
        XCTAssertTrue(tunnel.contains(ClientException(uid: me.uid, transport: .tcp, localPort: nil, remote: remote)))
        XCTAssertTrue(Exceptions.needed(by: me, role: .app, tunnelAddresses: [address]).isEmpty)
    }

    func testSharedServicesAreNeverOpenedForAWholeUser() {
        func remote(_ address: String, _ port: UInt16) -> RemoteEndpoint { RemoteEndpoint(address: address, isIPv6: false, port: port) }
        XCTAssertTrue(Exceptions.isShared(remote("1.1.1.1", 443)))
        XCTAssertTrue(Exceptions.isShared(remote("203.0.113.7", 53)))
        XCTAssertFalse(Exceptions.isShared(remote("203.0.113.7", 443)))
    }

    func testRequestSurvivesEncoding() throws {
        var request = Request()
        request.enabled = true
        request.allowed = ["/Applications/X.app"]
        request.guarding = true
        request.apps = ["/Applications/Y.app"]
        XCTAssertEqual(try JSONDecoder().decode(Request.self, from: JSONEncoder().encode(request)), request)
        // Written by the first version, which knew nothing of apps.
        let old = try JSONDecoder().decode(Request.self, from: Data(#"{"enabled":true,"allowed":[],"id":"x"}"#.utf8))
        XCTAssertTrue(old.enabled)
        XCTAssertEqual(old.apps, [])
    }
}
