import Darwin
import Foundation

public enum Paths {
    static let home = "/Library/Application Support/VPNSwitch"
    public static let guardTool = home + "/vpnswitch-guard"
    // Variables only so that the tests can use a folder of their own.
    public internal(set) static var request = home + "/control/request.json"
    public internal(set) static var status = "/var/run/vpnswitch.json"
}

/// What the user asked for. Written by the command, read by the daemon.
public struct Request: Codable, Equatable {
    public var id = UUID().uuidString
    /// The whole Mac needs a VPN.
    public var enabled = false
    /// Programs in the vpnswitch group need a VPN.
    public var guarding = false
    /// Apps that must be in that group whenever they run.
    public var apps: [String] = []
    /// Extra VPN clients.
    public var allowed: [String] = []
    public var lookupsUntil: Date?
    public init() {}

    // Every field is optional in the file, so one written by an older version
    // still counts.
    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        id = try values.decode(String.self, forKey: .id)
        enabled = try values.decode(Bool.self, forKey: .enabled)
        guarding = try values.decodeIfPresent(Bool.self, forKey: .guarding) ?? false
        apps = try values.decodeIfPresent([String].self, forKey: .apps) ?? []
        allowed = try values.decodeIfPresent([String].self, forKey: .allowed) ?? []
        lookupsUntil = try values.decodeIfPresent(Date.self, forKey: .lookupsUntil)
    }

    public static func read() throws -> Request? {
        // The daemon is root and this file belongs to the user: accept only a
        // small ordinary file.
        let fd = open(Paths.request, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else {
            if errno == ENOENT { return nil }
            throw FirewallError(description: "cannot read \(Paths.request): \(String(cString: strerror(errno)))")
        }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_size < 65536 else {
            throw FirewallError(description: "\(Paths.request) is not a normal file")
        }
        do {
            return try JSONDecoder().decode(Request.self, from: file.readToEnd() ?? Data())
        } catch {
            throw FirewallError(description: "\(Paths.request) is damaged; `vpnswitch on` or `off` replaces it")
        }
    }

    public func write() throws {
        try JSONEncoder().encode(self).write(to: URL(fileURLWithPath: Paths.request), options: .atomic)
        chmod(Paths.request, 0o644)
    }
}

/// What the daemon is doing. Readable by everyone.
public struct Status: Codable, Equatable {
    public enum Coverage: String, Codable { case nothing, apps, everything }

    public var pid: pid_t = getpid()
    public var requestID: String?
    /// What is covered by loaded rules right now.
    public var coverage = Coverage.nothing
    /// Chosen apps, and those of them that run outside the group.
    public var apps: [String] = []
    public var uncovered: [String] = []
    public var tunnel: String?
    public var tunnelOwner: String?
    public var lookupsOpen = false
    /// A DNS proxy that resends other programs' lookups.
    public var lookupRelay: String?
    public var error: String?
    public init() {}

    public static func read() -> Status? {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: Paths.status)),
              let status = try? JSONDecoder().decode(Status.self, from: data) else { return nil }
        // Another user's process answers EPERM, which still means it is alive.
        return kill(status.pid, 0) == 0 || errno == EPERM ? status : nil
    }

    func write() {
        try? JSONEncoder().encode(self).write(to: URL(fileURLWithPath: Paths.status), options: .atomic)
        chmod(Paths.status, 0o644)
    }
}
