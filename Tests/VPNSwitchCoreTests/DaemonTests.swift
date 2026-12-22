import XCTest
@testable import VPNSwitchCore

/// Rehearses the daemon's decisions with a pretend firewall and a pretend VPN.
final class DaemonTests: XCTestCase {
    final class PretendFirewall: RuleStore {
        var history: [String] = []
        var rules: String?
        var isActive = false
        var refuses = false
        func load(_ rules: String) throws {
            if refuses { throw FirewallError(description: "refused") }
            self.rules = rules
            history.append(rules)
        }
        func ensureActive() throws { isActive = true }
        func rulesPresent() -> Bool { rules != nil }
        func clear() throws { rules = nil; isActive = false }
    }

    private var folder = ""
    private var firewall = PretendFirewall()
    private var daemon: Daemon!
    private var tunnel: String?
    private var processes: [ProcessEntry] = []
    private var told: [String] = []
    private var clock = Date()

    private let hiddify = ProcessEntry(
        pid: 999_991, uid: 0, started: 1,
        path: "/Library/Application Support/Hiddify/AdminBgService/Hiddify.app/Contents/MacOS/Hiddify")

    override func setUpWithError() throws {
        folder = NSTemporaryDirectory() + "vpnswitch-daemon-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        Paths.request = folder + "/request.json"
        Paths.status = folder + "/status.json"
        firewall = PretendFirewall()
        processes = [hiddify]
        startDaemon()
    }

    override func tearDownWithError() throws { try? FileManager.default.removeItem(atPath: folder) }

    private func startDaemon() {
        daemon = Daemon(firewall: firewall)
        daemon.findTunnel = { [unowned self] in tunnel }
        daemon.listProcesses = { [unowned self] in processes }
        daemon.findOwner = { [unowned self] _, all in all.first { $0 == hiddify } }
        daemon.tell = { [unowned self] title, _ in told.append(title) }
    }

    private func ask(_ enabled: Bool) throws {
        var request = Request()
        request.enabled = enabled
        try request.write()
    }

    private func pass(_ seconds: Double = 0.1) { clock += seconds; daemon.tick(now: clock) }

    private func verdict(_ packet: Simulator.Packet) throws -> Simulator.Verdict {
        guard firewall.isActive, let rules = firewall.rules else { return .pass }
        return try Simulator(rules).verdict(packet)
    }

    private let app = Simulator.Packet(uid: 501)
    private let client = Simulator.Packet(to: "203.0.113.7", uid: 0)

    func testVPNShutsDownWhileInUse() throws {
        tunnel = "utun10"
        try ask(true)
        pass()
        XCTAssertNotEqual(try verdict(app), .pass)  // already, before anything goes wrong
        XCTAssertEqual(try verdict(client), .pass)
        XCTAssertEqual(try XCTUnwrap(Status.read()).tunnelOwner, "Hiddify")

        firewall.history = []
        tunnel = nil
        pass()
        // The very first rules loaded after the loss are already closed.
        XCTAssertNotEqual(try Simulator(firewall.history[0]).verdict(client), .pass)
        XCTAssertNotEqual(try verdict(app), .pass)
        XCTAssertNil(try XCTUnwrap(Status.read()).tunnel)
        XCTAssertEqual(told, [])
        pass(3)
        pass(3)
        XCTAssertEqual(told, ["VPN is off. Internet blocked"])

        tunnel = "utun11"
        pass()
        XCTAssertEqual(try verdict(client), .pass)
        XCTAssertNotEqual(try verdict(app), .pass)
        XCTAssertEqual(told.last, "VPN is back")
    }

    func testShortInterruptionIsNotAnnounced() throws {
        tunnel = "utun10"
        try ask(true)
        pass()
        tunnel = nil
        pass(1)
        tunnel = "utun10"
        pass(1)
        pass(5)
        XCTAssertEqual(told, [])
    }

    func testNothingButOffOpensTheNetwork() throws {
        try ask(true)
        pass()
        XCTAssertNotEqual(try verdict(app), .pass)
        try "{ damaged".write(toFile: Paths.request, atomically: true, encoding: .utf8)
        pass()
        XCTAssertNotEqual(try verdict(app), .pass)
        XCTAssertNotNil(try XCTUnwrap(Status.read()).error)
        try FileManager.default.removeItem(atPath: Paths.request)
        pass()
        XCTAssertNotEqual(try verdict(app), .pass)

        try ask(false)
        pass()
        XCTAssertEqual(try verdict(app), .pass)
        XCTAssertNil(firewall.rules)
        XCTAssertEqual(try XCTUnwrap(Status.read()).coverage, .nothing)
    }

    func testRestartKeepsTheSwitchOn() throws {
        try ask(true)
        pass()
        startDaemon()  // the kernel still has the old rules in the meantime
        XCTAssertNotEqual(try verdict(app), .pass)
        pass()
        XCTAssertNotEqual(try verdict(app), .pass)
        XCTAssertEqual(try XCTUnwrap(Status.read()).coverage, .everything)
    }

    func testDamagedSettingsAtStartKeepTheNetworkClosed() throws {
        try "{ damaged".write(toFile: Paths.request, atomically: true, encoding: .utf8)
        pass()
        XCTAssertNotEqual(try verdict(app), .pass)
        XCTAssertNotNil(try XCTUnwrap(Status.read()).error)
        try ask(false)
        pass()
        XCTAssertEqual(try verdict(app), .pass)
    }

    func testChosenAppOnly() throws {
        let chrome = "/Applications/Google Chrome.app"
        let guarded = ProcessEntry(pid: 999_993, uid: 501, started: 1, path: "\(chrome)/Contents/MacOS/Google Chrome", gid: Apps.guardGroup)
        let covered = Simulator.Packet(uid: 501, gid: Int(Apps.guardGroup))
        daemon.findResponsible = { $0 }
        var request = Request()
        request.guarding = true
        request.apps = [chrome]
        try request.write()
        processes.append(guarded)
        tunnel = "utun10"
        pass()
        XCTAssertEqual(try XCTUnwrap(Status.read()).coverage, .apps)
        XCTAssertEqual(try verdict(covered), .block)
        XCTAssertEqual(try verdict(app), .pass)
        XCTAssertEqual(try verdict(client), .pass)

        // The VPN shuts down: only the chosen app is cut off.
        tunnel = nil
        pass()
        XCTAssertEqual(try verdict(covered), .block)
        XCTAssertEqual(try verdict(app), .pass)
        pass(3)
        XCTAssertEqual(told, ["VPN is off. Google Chrome blocked"])
        tunnel = "utun10"
        pass()
        XCTAssertEqual(told.last, "VPN is back")

        // Closed, and opened again from the Dock, outside the group.
        var plain = guarded
        plain.gid = 20
        processes = [hiddify, plain]
        pass()
        XCTAssertEqual(try XCTUnwrap(Status.read()).uncovered, [chrome])
        XCTAssertEqual(try XCTUnwrap(Status.read()).tunnelOwner, "Hiddify")
        XCTAssertNotEqual(try verdict(app), .pass)
        XCTAssertEqual(try verdict(client), .pass)
        XCTAssertEqual(told.count, 3)
        tunnel = nil
        pass()
        XCTAssertNotEqual(try verdict(app), .pass)
        XCTAssertNotEqual(try verdict(client), .pass)

        processes = [hiddify, guarded]
        pass()
        XCTAssertEqual(try XCTUnwrap(Status.read()).coverage, .apps)
        XCTAssertEqual(try verdict(app), .pass)
        XCTAssertEqual(try verdict(covered), .block)
    }

    func testRestartWhileOffRemovesLeftovers() throws {
        try firewall.load("block drop quick all\n")
        try ask(false)
        pass()
        XCTAssertNil(firewall.rules)
    }

    func testRulesRemovedByOtherSoftwareComeBack() throws {
        tunnel = "utun10"
        try ask(true)
        pass()
        firewall.rules = nil
        firewall.isActive = false
        pass(6)
        XCTAssertNotEqual(try verdict(app), .pass)
    }

    func testRefusedRulesLeaveTheOldOnesInForce() throws {
        try ask(true)
        pass()
        firewall.refuses = true
        tunnel = "utun10"
        pass()
        XCTAssertNotEqual(try verdict(app), .pass)
        XCTAssertNotNil(try XCTUnwrap(Status.read()).error)
        firewall.refuses = false
        pass()
        XCTAssertEqual(try verdict(client), .pass)
        XCTAssertNil(try XCTUnwrap(Status.read()).error)
    }

    func testLookupsOpenOnlyForAFreshlyStartedClientOrOnRequest() throws {
        let lookup = Simulator.Packet(proto: "udp", to: "8.8.8.8", toPort: 53, uid: 65)
        try ask(true)
        pass()
        XCTAssertEqual(try verdict(lookup), .block)  // Hiddify's service alone does not open them

        let now = clock.timeIntervalSince1970
        processes.append(ProcessEntry(pid: 999_992, uid: 0, started: UInt64(now), path: "/opt/homebrew/sbin/openvpn"))
        pass(1)
        XCTAssertEqual(try verdict(lookup), .pass)
        pass(40)
        XCTAssertEqual(try verdict(lookup), .block)

        var request = try XCTUnwrap(Request.read())
        request.lookupsUntil = clock.addingTimeInterval(60)
        try request.write()
        pass(1)
        XCTAssertEqual(try verdict(lookup), .pass)
        pass(70)
        XCTAssertEqual(try verdict(lookup), .block)
    }
}
