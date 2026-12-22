import Darwin
import Foundation
import SystemConfiguration

public struct NetworkInterface: Equatable {
    public var name: String
    public var addresses: [String]
    public var isUp: Bool
}

public enum Network {
    /// Interfaces that VPN software creates. ppp is left out on purpose: it is
    /// also how a cable or a modem connects without any VPN.
    public static func isTunnel(_ name: String) -> Bool {
        for prefix in ["utun", "ipsec"] where name.hasPrefix(prefix) {
            let number = name.dropFirst(prefix.count)
            return !number.isEmpty && number.allSatisfy(\.isNumber)
        }
        return false
    }

    public static func interfaces() -> [NetworkInterface] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return [] }
        defer { freeifaddrs(head) }
        var found: [String: NetworkInterface] = [:]
        var order: [String] = []
        var next = head
        while let entry = next {
            next = entry.pointee.ifa_next
            let name = String(cString: entry.pointee.ifa_name)
            let flags = Int32(bitPattern: entry.pointee.ifa_flags)
            if found[name] == nil {
                order.append(name)
                found[name] = NetworkInterface(
                    name: name, addresses: [], isUp: flags & IFF_UP != 0 && flags & IFF_RUNNING != 0)
            }
            guard let address = entry.pointee.ifa_addr else { continue }
            let family = Int32(address.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(address, socklen_t(address.pointee.sa_len), &host, socklen_t(host.count),
                           nil, 0, NI_NUMERICHOST) == 0 {
                let text = String(cString: host)
                found[name]?.addresses.append(String(text.prefix(while: { $0 != "%" })))
            }
        }
        return order.compactMap { found[$0] }
    }

    /// Public addresses spread over the whole IPv4 range. They are only looked
    /// up in this Mac's routing table; nothing is sent to them.
    static let samples = [
        "1.1.1.1", "8.8.8.8", "23.32.3.7", "45.60.1.1", "104.16.132.229",
        "142.250.74.46", "151.101.1.140", "185.60.216.35", "203.119.1.1",
    ]

    /// The tunnel that carries this Mac's internet traffic, or nil when most
    /// of the internet is reached directly (no VPN, or only a partial one).
    public static func activeTunnel() -> String? {
        activeTunnel(routes: routeInterfaces(to: samples))
    }

    static func activeTunnel(routes: [String?]) -> String? {
        var votes: [String: Int] = [:]
        for case let name? in routes where isTunnel(name) { votes[name, default: 0] += 1 }
        guard votes.values.reduce(0, +) * 2 > routes.count else { return nil }
        return votes.max { ($0.value, $1.key) < ($1.value, $0.key) }?.key
    }

    /// Asks the kernel which interface it would use for each address.
    static func routeInterfaces(to addresses: [String]) -> [String?] {
        let fd = socket(PF_ROUTE, SOCK_RAW, AF_INET)
        guard fd >= 0 else { return addresses.map { _ in nil } }
        defer { close(fd) }
        var timeout = timeval(tv_sec: 0, tv_usec: 200_000)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        return addresses.enumerated().map { index, address in
            let headerSize = MemoryLayout<rt_msghdr>.size
            var request = [UInt8](repeating: 0, count: headerSize + MemoryLayout<sockaddr_in>.size)
            var header = rt_msghdr()
            header.rtm_msglen = UInt16(request.count)
            header.rtm_version = UInt8(RTM_VERSION)
            header.rtm_type = UInt8(RTM_GET)
            header.rtm_addrs = RTA_DST
            header.rtm_pid = getpid()
            header.rtm_seq = Int32(index + 1)
            var destination = sockaddr_in()
            destination.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            destination.sin_family = sa_family_t(AF_INET)
            inet_pton(AF_INET, address, &destination.sin_addr)
            request.withUnsafeMutableBytes {
                $0.storeBytes(of: header, as: rt_msghdr.self)
                $0.storeBytes(of: destination, toByteOffset: headerSize, as: sockaddr_in.self)
            }
            guard write(fd, request, request.count) == request.count else { return nil }

            var reply = [UInt8](repeating: 0, count: 2048)
            for _ in 0..<200 {  // other processes' routing messages arrive here too
                let count = read(fd, &reply, reply.count)
                guard count >= headerSize else { return nil }
                let answer = reply.withUnsafeBytes { $0.loadUnaligned(as: rt_msghdr.self) }
                guard answer.rtm_pid == getpid(), answer.rtm_seq == header.rtm_seq,
                      answer.rtm_type == UInt8(RTM_GET) else { continue }
                var name = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
                guard answer.rtm_errno == 0, if_indextoname(UInt32(answer.rtm_index), &name) != nil else { return nil }
                return String(cString: name)
            }
            return nil
        }
    }

    public static func isPrivate(_ address: String) -> Bool {
        var v4 = in_addr()
        if inet_pton(AF_INET, address, &v4) == 1 {
            let value = UInt32(bigEndian: v4.s_addr)
            return value >> 24 == 10 || value >> 20 == 0xAC1 || value >> 16 == 0xC0A8 || value >> 16 == 0xA9FE
        }
        let lower = address.lowercased()
        return lower.hasPrefix("fe8") || lower.hasPrefix("fc") || lower.hasPrefix("fd")
    }

    /// True when every configured DNS server sits on the local network and is
    /// reached outside the tunnel. The switch blocks those lookups.
    public static func lookupsNeedLocalNetwork() -> Bool {
        guard let store = SCDynamicStoreCreate(nil, "vpnswitch" as CFString, nil, nil),
              let dns = SCDynamicStoreCopyValue(store, "State:/Network/Global/DNS" as CFString) as? [String: Any],
              let servers = dns["ServerAddresses"] as? [String], !servers.isEmpty,
              servers.allSatisfy(isPrivate) else { return false }
        let v4 = servers.filter { !$0.contains(":") }
        guard !v4.isEmpty else { return false }
        return routeInterfaces(to: v4).allSatisfy { $0.map { !isTunnel($0) && $0 != "lo0" } ?? false }
    }

    // MARK: Leak test

    /// The interface with this Mac's real network connection.
    public static func physicalInterface() -> NetworkInterface? {
        interfaces().first { interface in
            interface.isUp && interface.name.hasPrefix("en")
                && interface.addresses.contains { !$0.contains(":") && !$0.hasPrefix("169.254.") }
        }
    }

    public enum DirectAttempt: Equatable { case blocked, reached }

    /// Tries to get out through `interface` directly, as an app does when the
    /// VPN has gone away. TCP: a connection. UDP: a DNS lookup of example.com.
    public static func attemptDirect(_ transport: Transport, to address: String, port: UInt16,
                                     through interface: String, seconds: Int32 = 3) -> DirectAttempt {
        let fd = socket(AF_INET, transport == .tcp ? SOCK_STREAM : SOCK_DGRAM, 0)
        guard fd >= 0 else { return .blocked }
        defer { close(fd) }
        var index = if_nametoindex(interface)
        guard setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, socklen_t(MemoryLayout<UInt32>.size)) == 0 else {
            return .blocked
        }
        _ = fcntl(fd, F_SETFL, O_NONBLOCK)
        var destination = sockaddr_in()
        destination.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        destination.sin_family = sa_family_t(AF_INET)
        destination.sin_port = port.bigEndian
        inet_pton(AF_INET, address, &destination.sin_addr)
        let connected = withUnsafePointer(to: &destination) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if transport == .tcp {
            if connected == 0 { return .reached }
            guard errno == EINPROGRESS else { return .blocked }
            var wait = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            guard poll(&wait, 1, seconds * 1000) == 1 else { return .blocked }
            var error: Int32 = 0
            var size = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size)
            // A refusal is an answer from the other side: the packet got out.
            return error == 0 || error == ECONNREFUSED ? .reached : .blocked
        }
        var query: [UInt8] = [0x13, 0x37, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in ["example", "com"] { query += [UInt8(label.utf8.count)] + Array(label.utf8) }
        query += [0, 0, 1, 0, 1]
        guard send(fd, query, query.count, 0) == query.count else { return .blocked }
        var wait = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard poll(&wait, 1, seconds * 1000) == 1 else { return .blocked }
        var reply = [UInt8](repeating: 0, count: 1024)
        return recv(fd, &reply, reply.count, 0) > 0 ? .reached : .blocked
    }
}
