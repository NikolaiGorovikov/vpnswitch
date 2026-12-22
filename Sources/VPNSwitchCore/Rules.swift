import Foundation

public enum Transport: String, Hashable { case tcp, udp }

public struct RemoteEndpoint: Hashable {
    public var address: String
    public var isIPv6: Bool
    public var port: UInt16
    public init(address: String, isIPv6: Bool, port: UInt16) {
        self.address = address
        self.isIPv6 = isIPv6
        self.port = port
    }
}

/// Traffic of a VPN client that may use a physical interface.
///
/// pf can match the user that owns a socket but not the program, so an
/// exception is tied to that user plus the socket's local port, the VPN
/// server's address, or both.
public struct ClientException: Hashable {
    public var uid: uid_t
    public var transport: Transport
    public var localPort: UInt16?
    public var remote: RemoteEndpoint?
    public init(uid: uid_t, transport: Transport, localPort: UInt16?, remote: RemoteEndpoint?) {
        self.uid = uid
        self.transport = transport
        self.localPort = localPort
        self.remote = remote
    }
}

/// Everything the firewall rules depend on.
public struct Policy: Equatable {
    /// Internet routes lead into a tunnel. Allows the local network too.
    public var tunnelUp = false
    /// The active tunnel belongs to a root process, whose own packets must get out.
    public var rootMayPass = false
    /// Name lookups may leave directly, so a VPN client can find its server.
    public var lookupsAllowed = false
    public var exceptions: Set<ClientException> = []
    /// Users running a VPN client. Their blocked packets vanish silently
    /// instead of failing at once, which leaves the socket open long enough
    /// for the daemon to see it; the client's retransmission then gets through.
    public var absorbedUIDs: Set<uid_t> = []
    /// Tunnel interfaces beyond the ones always listed.
    public var extraTunnels: Set<String> = []
    public init() {}
}

public enum Rules {
    /// Listed whether or not they exist, so a new tunnel works immediately.
    static let standardTunnels = (0..<32).map { "utun\($0)" } + (0..<4).map { "ipsec\($0)" }

    static let mDNSResponderUID: uid_t = 65

    /// Rules for covering chosen programs only: those in the vpnswitch group.
    /// Nothing here can match anyone else, the VPN client included.
    public static func groupText(tunnelUp: Bool, extraTunnels: Set<String>) -> String {
        let group = "group \(Apps.guardGroup)"
        var out = [localTable]
        for name in ["lo0"] + standardTunnels + extraTunnels.subtracting(standardTunnels).sorted() {
            out.append("pass quick on \(name) proto { tcp, udp } all \(group) no state")
        }
        if tunnelUp {
            out.append("block drop out quick proto { tcp, udp } from any to any port { 53, 853 } \(group)")
            out.append("pass out quick proto { tcp, udp } from any to <vpnswitch_local> \(group) no state")
            out.append("pass in quick proto { tcp, udp } from <vpnswitch_local> to any \(group) no state")
        }
        out.append("block drop quick proto { tcp, udp } all \(group)")
        return out.joined(separator: "\n") + "\n"
    }

    private static let localTable = "table <vpnswitch_local> const { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, "
        + "169.254.0.0/16, 224.0.0.0/4, 255.255.255.255, fe80::/10, fc00::/7, ff00::/8 }"

    /// Rules for covering the whole Mac. The first matching rule decides (`quick`), and
    /// no rule keeps state, so loading a new set affects open connections too.
    public static func text(for policy: Policy) -> String {
        var out: [String] = []

        out.append(localTable)
        out.append("table <vpnswitch_group> const { 224.0.0.0/4, 255.255.255.255, ff00::/8 }")

        // This Mac itself, and everything that is inside a tunnel.
        out.append("pass quick on lo0 all no state")
        for name in standardTunnels + policy.extraTunnels.subtracting(standardTunnels).sorted() {
            out.append("pass quick on \(name) all no state")
        }

        // Getting an address on the network, and learning that packets are too big.
        out.append("pass out quick inet proto udp from any port 68 to any port 67 no state")
        out.append("pass in quick inet proto udp from any port 67 to any port 68 no state")
        out.append("pass out quick inet6 proto udp from any port 546 to any port 547 no state")
        out.append("pass in quick inet6 proto udp from any port 547 to any port 546 no state")
        out.append("pass quick inet6 proto icmp6 all icmp6-type { routersol, routeradv, neighbrsol, neighbradv } no state")
        out.append("pass in quick inet proto icmp all icmp-type { unreach, timex } no state")
        out.append("pass in quick inet6 proto icmp6 all icmp6-type { unreach, toobig, timex, paramprob } no state")

        // IPsec, including the VPN built into macOS: encrypted by the kernel,
        // so there is no owning program to match.
        out.append("pass quick proto { esp, ah } all no state")
        out.append("pass out quick proto udp from any to any port { 500, 4500 } no state")
        out.append("pass in quick proto udp from any port { 500, 4500 } to any no state")

        for exception in policy.exceptions.sorted(by: { describe($0) < describe($1) }) {
            out += lines(for: exception)
        }
        if policy.tunnelUp && policy.rootMayPass {
            out.append("pass quick proto { tcp, udp } all user 0 no state")
        }
        if policy.lookupsAllowed {
            // Root as well: a DNS proxy such as Cisco's resends lookups as root.
            let users = "user { 0, \(mDNSResponderUID) }"
            out.append("pass out quick proto { tcp, udp } from any to any port { 53, 853 } \(users) no state")
            out.append("pass in quick proto { tcp, udp } from any port { 53, 853 } to any \(users) no state")
        }
        if policy.tunnelUp {
            // The local network, except lookups through the router: those
            // would tell its owner every site you open.
            out.append("block drop out quick proto { tcp, udp } from any to any port { 53, 853 }")
            out.append("pass out quick from any to <vpnswitch_local> no state")
            out.append("pass in quick from <vpnswitch_local> to any no state")
        }
        if !policy.absorbedUIDs.isEmpty {
            let users = "user { " + policy.absorbedUIDs.sorted().map(String.init).joined(separator: ", ") + " }"
            for (family, gateway) in [("inet", "127.0.0.1"), ("inet6", "::1")] {
                out.append("pass out quick route-to (lo0 \(gateway)) \(family) proto { tcp, udp } "
                    + "from any to ! <vpnswitch_group> \(users) no state")
            }
        }
        out.append("block drop quick all")
        return out.joined(separator: "\n") + "\n"
    }

    private static func lines(for e: ClientException) -> [String] {
        let family = e.remote.map { $0.isIPv6 ? "inet6 " : "inet " } ?? ""
        let local = e.localPort.map { " port \($0)" } ?? ""
        let remote = e.remote.map { "\($0.address) port \($0.port)" } ?? "any"
        // Never emit a rule that would match everything a user sends.
        guard e.localPort != nil || e.remote != nil else { return [] }
        return [
            "pass out quick \(family)proto \(e.transport.rawValue) from any\(local) to \(remote) user \(e.uid) no state",
            "pass in quick \(family)proto \(e.transport.rawValue) from \(remote) to any\(local) user \(e.uid) no state",
        ]
    }

    private static func describe(_ e: ClientException) -> String {
        "\(e.uid) \(e.transport.rawValue) \(e.localPort ?? 0) \(e.remote?.address ?? "") \(e.remote?.port ?? 0)"
    }
}
