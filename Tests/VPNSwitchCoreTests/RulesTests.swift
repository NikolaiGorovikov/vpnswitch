import XCTest
@testable import VPNSwitchCore

/// Runs packets through the rules as pfctl itself reads them (`pfctl -n`
/// parses without loading anything and needs no root).
struct Simulator {
    enum Verdict: Equatable { case pass, block, absorb }
    struct Packet {
        var out = true
        var interface = "en0"
        var proto = "tcp"
        var from = "192.168.1.110"
        var fromPort = 50000
        var to = "93.184.216.34"
        var toPort = 443
        var uid: Int? = 501
        var gid: Int? = 20
        var icmpType: String?
    }

    var rules: [[String]] = []
    var tables: [String: [String]] = [:]

    init(_ text: String) throws {
        let result = run("/sbin/pfctl", ["-n", "-v", "-o", "none", "-a", Firewall.anchor, "-f", "-"], input: text)
        XCTAssertEqual(result.status, 0, result.output)
        for line in result.output.split(separator: "\n").map(String.init) {
            if line.hasPrefix("table <") {
                let name = String(line.dropFirst(7).prefix { $0 != ">" })
                tables[name] = line.split(separator: "{")[1].split(separator: "}")[0].split(separator: " ").map(String.init)
            } else if line.hasPrefix("pass") || line.hasPrefix("block") {
                rules.append(line.split(separator: " ").map(String.init))
            }
        }
        XCTAssertEqual(rules.last?.prefix(3).joined(separator: " "), "block drop quick")
    }

    private func contains(_ network: String, _ address: String) -> Bool {
        let parts = network.split(separator: "/").map(String.init)
        func bytes(_ text: String) -> [UInt8] {
            var v4 = in_addr(), v6 = in6_addr()
            if inet_pton(AF_INET, text, &v4) == 1 { return withUnsafeBytes(of: v4) { Array($0) } }
            if inet_pton(AF_INET6, text, &v6) == 1 { return withUnsafeBytes(of: v6) { Array($0) } }
            XCTFail("not an address: \(text)")
            return []
        }
        let a = bytes(parts[0]), b = bytes(address)
        guard a.count == b.count else { return false }
        let length = parts.count > 1 ? Int(parts[1])! : a.count * 8
        return (0..<length).allSatisfy { (a[$0 / 8] ^ b[$0 / 8]) & (0x80 >> UInt8($0 % 8)) == 0 }
    }

    func verdict(_ p: Packet) -> Verdict {
        rules: for rule in rules {
            var absorbs = false
            var i = 0
            func next() -> String { i += 1; return rule[i] }
            var side = "", isInverted = false
            while i < rule.count {
                let word = rule[i]
                switch word {
                case "pass", "block", "drop", "quick", "all", "no", "state": break
                case "out": if !p.out { continue rules }
                case "in": if p.out { continue rules }
                case "on": if next() != p.interface { continue rules }
                case "route-to": absorbs = true; i += 2
                case "inet": if p.from.contains(":") { continue rules }
                case "inet6": if !p.from.contains(":") { continue rules }
                case "proto":
                    let name = next()
                    if name != p.proto { continue rules }
                case "from", "to":
                    side = word
                    isInverted = false
                    var address = next()
                    if address == "!" { isInverted = true; address = next() }
                    if address == "any" { break }
                    let packetAddress = side == "from" ? p.from : p.to
                    let networks = address.hasPrefix("<") ? tables[String(address.dropFirst().dropLast())]! : [address]
                    if networks.contains(where: { contains($0, packetAddress) }) == isInverted { continue rules }
                case "port":
                    XCTAssertEqual(next(), "=")
                    let text = next()
                    let port = Int(text) ?? ["domain": 53, "https": 443, "bootpc": 68, "bootps": 67][text] ?? -1
                    if port != (side == "from" ? p.fromPort : p.toPort) { continue rules }
                case "user":
                    XCTAssertEqual(next(), "=")
                    if Int(next()) != p.uid { continue rules }
                case "group":
                    XCTAssertEqual(next(), "=")
                    if Int(next()) != p.gid { continue rules }
                case "icmp-type", "icmp6-type": if next() != p.icmpType { continue rules }
                default: XCTFail("unknown word \(word) in \(rule)")
                }
                i += 1
            }
            return rule[0] == "block" ? .block : absorbs ? .absorb : .pass
        }
        return .pass  // pf passes what no rule matches
    }
}

final class RulesTests: XCTestCase {
    typealias Packet = Simulator.Packet

    func policy(up: Bool, root: Bool = false, change: (inout Policy) -> Void = { _ in }) -> Policy {
        var policy = Policy()
        policy.tunnelUp = up
        policy.rootMayPass = root
        change(&policy)
        return policy
    }

    func testAppsNeverReachTheInternetDirectly() throws {
        let server = RemoteEndpoint(address: "203.0.113.7", isIPv6: false, port: 443)
        for up in [true, false] {
            for root in [true, false] {
                let simulator = try Simulator(Rules.text(for: policy(up: up, root: root) {
                    $0.absorbedUIDs = [0, 501]
                    $0.lookupsAllowed = !up
                    $0.exceptions = [
                        ClientException(uid: 501, transport: .tcp, localPort: nil, remote: server),
                        ClientException(uid: 501, transport: .udp, localPort: 41000, remote: nil),
                        ClientException(uid: 0, transport: .tcp, localPort: nil,
                                        remote: RemoteEndpoint(address: "1.1.1.1", isIPv6: false, port: 443)),
                    ]
                }))
                for interface in ["en0", "en7", "bridge100", "awdl0", "ppp0"] {
                    for uid in [501, 502, 65, nil] {
                        for (from, to) in [("192.168.1.110", "93.184.216.34"), ("192.168.1.110", "1.1.1.1"),
                                           ("172.19.0.1", "8.8.8.8"), ("198.51.100.2", "93.184.216.34"),
                                           ("2001:db8::5", "2606:4700::1111")] {
                            for proto in ["tcp", "udp"] {
                                for port in [80, 443, 53, 853, 22] {
                                    if uid == 65, !up, port == 53 || port == 853 { continue }  // lookups open
                                    let packet = Packet(interface: interface, proto: proto, from: from, to: to,
                                                        toPort: port, uid: uid)
                                    XCTAssertNotEqual(simulator.verdict(packet), .pass, "\(packet) up=\(up)")
                                    let reply = Packet(out: false, interface: interface, proto: proto, from: to,
                                                       fromPort: port, to: from, toPort: 50000, uid: uid)
                                    XCTAssertEqual(simulator.verdict(reply), .block, "\(reply) up=\(up)")
                                }
                            }
                            let ping = Packet(interface: interface, proto: from.contains(":") ? "ipv6-icmp" : "icmp",
                                              from: from, to: to, uid: nil, icmpType: "echoreq")
                            XCTAssertEqual(simulator.verdict(ping), .block)
                        }
                    }
                }
            }
        }
    }

    func testTunnelsAndThisMacAlwaysWork() throws {
        for up in [true, false] {
            let simulator = try Simulator(Rules.text(for: policy(up: up) { $0.extraTunnels = ["utun10", "utun77"] }))
            for interface in ["lo0", "utun0", "utun10", "utun31", "utun77", "ipsec0"] {
                for out in [true, false] {
                    XCTAssertEqual(simulator.verdict(Packet(out: out, interface: interface)), .pass)
                    XCTAssertEqual(simulator.verdict(Packet(out: out, interface: interface, proto: "udp", toPort: 53)), .pass)
                }
            }
        }
    }

    func testRootClientKeepsItsConnectionsWhileUp() throws {
        let up = try Simulator(Rules.text(for: policy(up: true, root: true)))
        for proto in ["tcp", "udp"] {
            XCTAssertEqual(up.verdict(Packet(proto: proto, to: "203.0.113.7", uid: 0)), .pass)
            XCTAssertEqual(up.verdict(Packet(out: false, proto: proto, from: "203.0.113.7", fromPort: 443,
                                             to: "192.168.1.110", toPort: 50001, uid: 0)), .pass)
        }
        XCTAssertEqual(up.verdict(Packet(proto: "udp", to: "1.1.1.1", toPort: 53, uid: 0)), .pass)
        // Once the tunnel is gone, root programs are blocked as well.
        let down = try Simulator(Rules.text(for: policy(up: false, root: true)))
        XCTAssertEqual(down.verdict(Packet(uid: 0)), .block)
        // And a tunnel run by the user's own app does not open anything for root.
        let user = try Simulator(Rules.text(for: policy(up: true, root: false)))
        XCTAssertEqual(user.verdict(Packet(uid: 0)), .block)
    }

    func testLocalNetworkOnlyWhileUpAndWithoutItsDNS() throws {
        let up = try Simulator(Rules.text(for: policy(up: true)))
        let down = try Simulator(Rules.text(for: policy(up: false)))
        for to in ["10.0.0.1", "192.168.1.1", "224.0.0.251", "255.255.255.255"] {
            XCTAssertEqual(up.verdict(Packet(proto: "udp", to: to, toPort: 5353)), .pass)
            XCTAssertEqual(up.verdict(Packet(proto: "udp", to: to, toPort: 53)), .block)
            XCTAssertEqual(down.verdict(Packet(proto: "udp", to: to, toPort: 5353)), .block)
        }
        XCTAssertEqual(up.verdict(Packet(out: false, from: "192.168.1.55", to: "192.168.1.110", toPort: 7000)), .pass)
        XCTAssertEqual(up.verdict(Packet(from: "fe80::1", to: "fe80::2", uid: 501)), .pass)
        XCTAssertEqual(down.verdict(Packet(from: "fe80::1", to: "fe80::2", uid: 501)), .block)
    }

    func testAddressingWorksWithoutAVPN() throws {
        let down = try Simulator(Rules.text(for: policy(up: false)))
        XCTAssertEqual(down.verdict(Packet(proto: "udp", from: "0.0.0.0", fromPort: 68, to: "255.255.255.255", toPort: 67, uid: 0)), .pass)
        XCTAssertEqual(down.verdict(Packet(out: false, proto: "udp", from: "192.168.1.1", fromPort: 67, to: "192.168.1.110", toPort: 68, uid: 0)), .pass)
        XCTAssertEqual(down.verdict(Packet(proto: "ipv6-icmp", from: "fe80::1", to: "ff02::2", uid: nil, icmpType: "routersol")), .pass)
        XCTAssertEqual(down.verdict(Packet(out: false, proto: "icmp", from: "203.0.113.7", to: "192.168.1.110", uid: nil, icmpType: "unreach")), .pass)
        XCTAssertEqual(down.verdict(Packet(proto: "esp", to: "203.0.113.7", uid: nil)), .pass)
        XCTAssertEqual(down.verdict(Packet(proto: "udp", to: "203.0.113.7", toPort: 4500, uid: nil)), .pass)
    }

    func testReconnectingClient() throws {
        let absorbing = try Simulator(Rules.text(for: policy(up: false) { $0.absorbedUIDs = [0, 501] }))
        XCTAssertEqual(absorbing.verdict(Packet(uid: 501)), .absorb)
        XCTAssertEqual(absorbing.verdict(Packet(from: "2001:db8::5", to: "2606:4700::1111", uid: 0)), .absorb)
        XCTAssertEqual(absorbing.verdict(Packet(uid: 65)), .block)

        let exact = RemoteEndpoint(address: "1.1.1.1", isIPv6: false, port: 443)
        let learned = try Simulator(Rules.text(for: policy(up: false) {
            $0.absorbedUIDs = [501]
            $0.exceptions = [
                ClientException(uid: 501, transport: .tcp, localPort: nil,
                                remote: RemoteEndpoint(address: "203.0.113.7", isIPv6: false, port: 443)),
                ClientException(uid: 501, transport: .tcp, localPort: 50123, remote: exact),
                ClientException(uid: 501, transport: .udp, localPort: 41641, remote: nil),
                ClientException(uid: 501, transport: .tcp, localPort: nil,
                                remote: RemoteEndpoint(address: "2001:db8::9", isIPv6: true, port: 8443)),
                ClientException(uid: 501, transport: .tcp, localPort: nil, remote: nil),  // must be ignored
            ]
        }))
        XCTAssertEqual(learned.verdict(Packet(to: "203.0.113.7")), .pass)
        XCTAssertEqual(learned.verdict(Packet(to: "203.0.113.7", uid: 0)), .block)
        XCTAssertEqual(learned.verdict(Packet(to: "203.0.113.7", toPort: 80)), .absorb)
        XCTAssertEqual(learned.verdict(Packet(from: "2001:db8::5", to: "2001:db8::9", toPort: 8443)), .pass)
        XCTAssertEqual(learned.verdict(Packet(fromPort: 50123, to: "1.1.1.1")), .pass)
        XCTAssertEqual(learned.verdict(Packet(fromPort: 50124, to: "1.1.1.1")), .absorb)
        XCTAssertEqual(learned.verdict(Packet(proto: "udp", fromPort: 41641, to: "203.0.113.9", toPort: 51820)), .pass)
        XCTAssertEqual(learned.verdict(Packet(out: false, proto: "udp", from: "203.0.113.9", fromPort: 51820, to: "192.168.1.110", toPort: 41641)), .pass)
        XCTAssertEqual(learned.verdict(Packet()), .absorb)
    }

    func testChosenAppsOnly() throws {
        let covered = Int(Apps.guardGroup)
        for up in [true, false] {
            let simulator = try Simulator(Rules.groupText(tunnelUp: up, extraTunnels: ["utun50"]))
            for interface in ["en0", "en7", "bridge100", "awdl0", "ppp0"] {
                for (from, to) in [("192.168.1.110", "93.184.216.34"), ("198.51.100.2", "203.0.113.7"),
                                   ("172.19.0.1", "8.8.8.8"), ("2001:db8::5", "2606:4700::1111")] {
                    for proto in ["tcp", "udp"] {
                        for port in [80, 443, 53, 853, 500, 4500] {
                            var packet = Packet(interface: interface, proto: proto, from: from, to: to, toPort: port, gid: covered)
                            XCTAssertEqual(simulator.verdict(packet), .block, "\(packet) up=\(up)")
                            packet.uid = 0
                            XCTAssertEqual(simulator.verdict(packet), .block)
                            let reply = Packet(out: false, interface: interface, proto: proto, from: to, fromPort: port,
                                               to: from, toPort: 50000, gid: covered)
                            XCTAssertEqual(simulator.verdict(reply), .block, "\(reply) up=\(up)")
                            // Everyone else, the VPN client included, is left alone.
                            for other in [20, 0, nil] {
                                XCTAssertEqual(simulator.verdict(Packet(interface: interface, proto: proto, from: from, to: to,
                                                                        toPort: port, gid: other)), .pass)
                            }
                        }
                    }
                }
            }
            for interface in ["lo0", "utun3", "utun10", "utun50", "ipsec0"] {
                XCTAssertEqual(simulator.verdict(Packet(interface: interface, gid: covered)), .pass)
                XCTAssertEqual(simulator.verdict(Packet(out: false, interface: interface, gid: covered)), .pass)
            }
            XCTAssertEqual(simulator.verdict(Packet(to: "192.168.1.9", gid: covered)), up ? .pass : .block)
            XCTAssertEqual(simulator.verdict(Packet(proto: "udp", to: "192.168.1.1", toPort: 53, gid: covered)), .block)
        }
    }

    func testLookupWindow() throws {
        let open = try Simulator(Rules.text(for: policy(up: false) { $0.lookupsAllowed = true }))
        XCTAssertEqual(open.verdict(Packet(proto: "udp", to: "8.8.8.8", toPort: 53, uid: 65)), .pass)
        XCTAssertEqual(open.verdict(Packet(proto: "udp", to: "8.8.8.8", toPort: 53, uid: 0)), .pass)
        XCTAssertEqual(open.verdict(Packet(proto: "udp", to: "8.8.8.8", toPort: 53, uid: 501)), .block)
        XCTAssertEqual(open.verdict(Packet(to: "8.8.8.8", uid: 65)), .block)
    }
}
