import Darwin
import Foundation

public enum ClientRole: Equatable {
    /// Runs the tunnel itself; its remote addresses are VPN servers.
    /// `startsOnConnect`: the process exists only while connecting or connected.
    case tunnel(startsOnConnect: Bool)
    /// The rest of a VPN app: sign-in, server lists.
    case app
}

/// Decides from its path whether a program is a VPN client.
public final class ClientCatalog {
    private let allowed: [String]
    private var tunnelBundles: [String: Bool] = [:]
    private var vpnApps: [String: Bool] = [:]

    public init(allowed: [String]) {
        self.allowed = allowed.map { $0.hasSuffix("/") ? String($0.dropLast()) : $0 }
    }

    /// macOS's own VPN clients (IKEv2, Cisco IPSec).
    static let system: Set<String> = [
        "/System/Library/Frameworks/NetworkExtension.framework/PlugIns/NEIKEv2Provider.appex/Contents/MacOS/NEIKEv2Provider",
        "/usr/sbin/racoon",
    ]

    /// Command-line clients started for one connection.
    static let tools: Set<String> = [
        "openvpn", "openconnect", "wireguard-go", "amneziawg-go", "boringtun", "boringtun-cli",
        "sing-box", "hiddifycli", "xray", "v2ray", "mihomo", "verge-mihomo", "clash", "clash-meta",
        "hysteria", "hysteria2", "tun2socks", "tun2proxy", "naive", "trojan", "trojan-go", "sslocal",
        "openfortivpn", "sstpc", "vpnc",
    ]

    /// Background services that run whether or not the VPN is connected.
    static let services: Set<String> = ["tailscaled", "vpnagentd", "warp-svc", "pangps", "charon"]

    /// Apps that bring their tunnel in a helper instead of a network extension.
    /// The others are recognised by the extension inside them.
    static let appNames = [
        "vpn", "hiddify", "sing-box", "v2ray", "nekoray", "nekobox", "throne", "karing", "clashx", "clash verge",
        "flclash", "tunnelblick", "viscosity", "wireguard", "amnezia", "mullvad", "surfshark", "windscribe",
        "cloudflare warp", "private internet access", "cisco secure client", "globalprotect",
    ]

    public func role(of path: String, uid: uid_t) -> ClientRole? {
        if Self.system.contains(path) { return .tunnel(startsOnConnect: true) }
        for prefix in ["/System/", "/usr/libexec/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/Library/Apple/"]
        where path.hasPrefix(prefix) { return nil }

        if let bundle = Self.enclosing([".appex", ".systemextension"], of: path, outermost: false) {
            if isPacketTunnel(bundle) { return .tunnel(startsOnConnect: bundle.hasSuffix(".appex")) }
            // A system extension that is not a tunnel (a filter or DNS proxy)
            // handles other programs' traffic, so it never counts as a client.
            if bundle.hasSuffix(".systemextension") { return nil }
        }
        if let app = Self.enclosing([".app"], of: path, outermost: true), isVPNApp(app) {
            return uid == 0 ? .tunnel(startsOnConnect: false) : .app
        }
        let name = (path as NSString).lastPathComponent.lowercased()
        if Self.tools.contains(name) { return .tunnel(startsOnConnect: true) }
        if Self.services.contains(name) { return .tunnel(startsOnConnect: false) }
        if allowed.contains(where: { path == $0 || path.hasPrefix($0 + "/") }) {
            return .tunnel(startsOnConnect: false)
        }
        return nil
    }

    static func enclosing(_ suffixes: [String], of path: String, outermost: Bool) -> String? {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        let matches = parts.indices.dropLast().filter { i in suffixes.contains { parts[i].hasSuffix($0) } }
        guard let end = outermost ? matches.first : matches.last else { return nil }
        return parts[...end].joined(separator: "/")
    }

    private func isVPNApp(_ app: String) -> Bool {
        if let known = vpnApps[app] { return known }
        let name = ((app as NSString).lastPathComponent as NSString).deletingPathExtension.lowercased()
        let result = allowed.contains(app)
            || Self.appNames.contains { name.contains($0) }
            || Self.extensions(in: app).contains(where: isPacketTunnel)
        vpnApps[app] = result
        return result
    }

    private static func extensions(in app: String) -> [String] {
        // "Contents/..." is a Mac app, the rest an iPhone or iPad app on a Mac.
        ["Contents/PlugIns", "Contents/Library/SystemExtensions", "PlugIns", "Extensions"].flatMap { folder in
            ((try? FileManager.default.contentsOfDirectory(atPath: "\(app)/\(folder)")) ?? [])
                .filter { $0.hasSuffix(".appex") || $0.hasSuffix(".systemextension") }
                .map { "\(app)/\(folder)/\($0)" }
        }
    }

    private func isPacketTunnel(_ bundle: String) -> Bool {
        if let known = tunnelBundles[bundle] { return known }
        let result = Self.provides("packet-tunnel", bundle)
        tunnelBundles[bundle] = result
        return result
    }

    private static func provides(_ kind: String, _ bundle: String) -> Bool {
        let kind = "com.apple.networkextension.\(kind)"
        let info = NSDictionary(contentsOfFile: "\(bundle)/Contents/Info.plist")
            ?? NSDictionary(contentsOfFile: "\(bundle)/Info.plist")
        let point = (info?["NSExtension"] as? [String: Any])?["NSExtensionPointIdentifier"] as? String
        let classes = (info?["NetworkExtension"] as? [String: Any])?["NEProviderClasses"] as? [String: Any]
        return point == kind || classes?[kind] != nil
    }

    /// The name of a running DNS proxy, which resends other programs' name
    /// lookups under its own user.
    static func lookupRelay(among processes: [ProcessEntry]) -> String? {
        for process in processes {
            guard let bundle = enclosing([".systemextension"], of: process.path, outermost: true),
                  provides("dns-proxy", bundle) else { continue }
            let info = NSDictionary(contentsOfFile: "\(bundle)/Contents/Info.plist")
            return info?["CFBundleDisplayName"] as? String ?? info?["CFBundleName"] as? String
                ?? displayName(of: process.path)
        }
        return nil
    }

    /// "Hiddify" for /Applications/Hiddify.app/..., otherwise the file name.
    public static func displayName(of path: String) -> String {
        let bundle = enclosing([".app"], of: path, outermost: true)
            ?? enclosing([".systemextension"], of: path, outermost: true)
        return (((bundle ?? path) as NSString).lastPathComponent as NSString)
            .deletingPathExtension
    }
}

public struct ProcessEntry: Hashable {
    public var pid: pid_t
    public var uid: uid_t
    public var started: UInt64
    public var path: String
    /// The effective group, which is what the packet filter matches.
    public var gid: gid_t = 0
}

public enum Processes {
    public static func all() -> [ProcessEntry] {
        let capacity = Int(proc_listallpids(nil, 0)) + 64
        var pids = [pid_t](repeating: 0, count: capacity)
        let count = Int(proc_listallpids(&pids, Int32(capacity * MemoryLayout<pid_t>.size)))
        return pids.prefix(max(0, count)).compactMap(entry)
    }

    public static func entry(_ pid: pid_t) -> ProcessEntry? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard pid > 0, proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        guard proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else { return nil }
        return ProcessEntry(pid: pid, uid: info.pbi_uid, started: info.pbi_start_tvsec,
                            path: String(cString: buffer), gid: info.pbi_gid)
    }

    /// The app on whose behalf a system service runs, as macOS itself keeps
    /// track of it for privacy permissions.
    static func responsible(for pid: pid_t) -> pid_t { responsibleFunction?(pid) ?? pid }

    private static let responsibleFunction: (@convention(c) (pid_t) -> pid_t)? = {
        let everywhere = UnsafeMutableRawPointer(bitPattern: -2)  // RTLD_DEFAULT
        return dlsym(everywhere, "responsibility_get_pid_responsible_for_pid").map {
            unsafeBitCast($0, to: (@convention(c) (pid_t) -> pid_t).self)
        }
    }()

    static func sockets(of pid: pid_t) -> [socket_info] {
        let stride = MemoryLayout<proc_fdinfo>.stride
        let needed = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard needed > 0 else { return [] }
        var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(needed) / stride + 32)
        let used = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, Int32(fds.count * stride))
        guard used > 0 else { return [] }
        return fds.prefix(Int(used) / stride).compactMap { fd in
            guard fd.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) else { return nil }
            var info = socket_fdinfo()
            let size = Int32(MemoryLayout<socket_fdinfo>.size)
            guard proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &info, size) == size else { return nil }
            return info.psi
        }
    }

    /// The program that holds the given tunnel open. Programs that are not
    /// part of macOS are preferred: for app-based VPNs the system holds the
    /// tunnel as well.
    public static func owner(ofTunnel name: String, among processes: [ProcessEntry]) -> ProcessEntry? {
        guard name.hasPrefix("utun"), let number = UInt32(name.dropFirst(4)) else { return nil }
        let holders = processes.filter { process in
            sockets(of: process.pid).contains { socket in
                guard socket.soi_kind == Int32(SOCKINFO_KERN_CTL) else { return false }
                var control = socket.soi_proto.pri_kern_ctl
                let label = withUnsafePointer(to: &control.kcsi_name) {
                    $0.withMemoryRebound(to: CChar.self, capacity: Int(MAX_KCTL_NAME)) { String(cString: $0) }
                }
                return label == "com.apple.net.utun_control" && control.kcsi_unit == number + 1
            }
        }
        return holders.first { !$0.path.hasPrefix("/usr/libexec/") && !$0.path.hasPrefix("/System/") } ?? holders.first
    }
}

public enum Exceptions {
    /// Services many programs share. Other programs of the same user must not
    /// reach them just because a VPN client does. This holds for root too: a
    /// DNS proxy resends every program's lookups as root.
    static func isShared(_ remote: RemoteEndpoint) -> Bool {
        let resolvers: Set<String> = [
            "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222",
            "208.67.220.220", "77.88.8.8", "77.88.8.1", "94.140.14.14", "94.140.15.15",
        ]
        return remote.port == 53 || remote.port == 853 || resolvers.contains(remote.address)
    }

    /// What `process` needs: the exact connections it has open, and for a
    /// tunnel process any new connection to the same server.
    static func needed(by process: ProcessEntry, role: ClientRole, tunnelAddresses: Set<String>) -> Set<ClientException> {
        var result: Set<ClientException> = []
        for socket in Processes.sockets(of: process.pid) {
            let transport: Transport
            let info: in_sockinfo
            switch socket.soi_kind {
            case Int32(SOCKINFO_TCP):
                transport = .tcp
                info = socket.soi_proto.pri_tcp.tcpsi_ini
            case Int32(SOCKINFO_IN) where socket.soi_protocol == IPPROTO_UDP:
                transport = .udp
                info = socket.soi_proto.pri_in
            default: continue
            }
            let localPort = UInt16(truncatingIfNeeded: info.insi_lport).byteSwapped
            let remotePort = UInt16(truncatingIfNeeded: info.insi_fport).byteSwapped
            guard localPort != 0 else { continue }
            let isIPv6 = info.insi_vflag & UInt8(INI_IPV4) == 0
            let local = text(info.insi_laddr, isIPv6: isIPv6)
            if local.hasPrefix("127.") || local == "::1" || tunnelAddresses.contains(local) { continue }

            if transport == .udp {
                result.insert(ClientException(uid: process.uid, transport: .udp, localPort: localPort, remote: nil))
                continue
            }
            let address = text(info.insi_faddr, isIPv6: isIPv6)
            guard remotePort != 0, !address.hasPrefix("127."), address != "::1", address != "::",
                  address != "0.0.0.0", !address.hasPrefix("fe80") else { continue }
            let remote = RemoteEndpoint(address: address, isIPv6: isIPv6, port: remotePort)
            var port: UInt16? = localPort
            if case .tunnel = role, !isShared(remote) { port = nil }
            result.insert(ClientException(uid: process.uid, transport: .tcp, localPort: port, remote: remote))
        }
        return result
    }

    private static func text<Address>(_ address: Address, isIPv6: Bool) -> String {
        // The kernel's union: 16 bytes, with an IPv4 address in the last 4.
        withUnsafeBytes(of: address) { raw in
            var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            let start = raw.baseAddress!.advanced(by: isIPv6 ? 0 : 12)
            inet_ntop(isIPv6 ? AF_INET6 : AF_INET, start, &buffer, socklen_t(buffer.count))
            return String(cString: buffer)
        }
    }
}
