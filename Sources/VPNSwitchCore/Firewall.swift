import Darwin
import Foundation

public struct CommandResult {
    public var status: Int32
    public var output: String
}

@discardableResult
public func run(_ tool: String, _ arguments: [String], input: String? = nil) -> CommandResult {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: tool)
    process.arguments = arguments
    let output = Pipe()
    process.standardOutput = output
    process.standardError = output
    let stdin = Pipe()
    process.standardInput = input == nil ? FileHandle.nullDevice : stdin
    do { try process.run() } catch { return CommandResult(status: -1, output: "\(tool): \(error.localizedDescription)") }
    if let input {
        try? stdin.fileHandleForWriting.write(contentsOf: Data(input.utf8))
        try? stdin.fileHandleForWriting.close()
    }
    let data = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    return CommandResult(status: process.terminationStatus, output: String(decoding: data, as: UTF8.self))
}

public struct FirewallError: Error, CustomStringConvertible {
    public var description: String
}

protocol RuleStore {
    func load(_ rules: String) throws
    func ensureActive() throws
    func rulesPresent() -> Bool
    func clear() throws
}

/// The rules live in their own anchor of macOS's packet filter, inside the
/// `com.apple/*` anchor point that /etc/pf.conf already evaluates. No system
/// file is changed and other software's rules are left alone. The kernel keeps
/// the rules when this program stops.
public final class Firewall: RuleStore {
    public static let anchor = "com.apple/000.vpnswitch"
    static let pfctl = "/sbin/pfctl"
    static let tokenFile = "/var/db/vpnswitch.token"

    public init() {}

    /// Replaces the whole rule set in one step; there is no moment without rules.
    public func load(_ rules: String) throws {
        let result = run(Self.pfctl, ["-o", "none", "-a", Self.anchor, "-f", "-"], input: rules)
        guard result.status == 0 else { throw FirewallError(description: "pfctl refused the rules: \(result.output)") }
    }

    /// Turns the packet filter on and checks that our rules are consulted.
    public func ensureActive() throws {
        if !run(Self.pfctl, ["-s", "info"]).output.contains("Status: Enabled") {
            let result = run(Self.pfctl, ["-E"])
            guard result.status == 0 else { throw FirewallError(description: "could not enable pf: \(result.output)") }
            if let line = result.output.split(separator: "\n").first(where: { $0.contains("Token") }),
               let token = line.split(separator: ":").last?.trimmingCharacters(in: .whitespaces) {
                try? "\(Self.bootID()) \(token)".write(toFile: Self.tokenFile, atomically: true, encoding: .utf8)
            }
        }
        if !anchorPointExists() {
            run(Self.pfctl, ["-f", "/etc/pf.conf"])
            guard anchorPointExists() else {
                throw FirewallError(description: "/etc/pf.conf no longer has the line: anchor \"com.apple/*\"")
            }
        }
    }

    public func rulesPresent() -> Bool {
        run(Self.pfctl, ["-a", Self.anchor, "-s", "rules"]).output.contains("block drop quick")
    }

    private func anchorPointExists() -> Bool {
        run(Self.pfctl, ["-s", "rules"]).output.contains("anchor \"com.apple/*\"")
    }

    /// Removes our rules, and turns pf off again unless something else uses it.
    public func clear() throws {
        let result = run(Self.pfctl, ["-a", Self.anchor, "-F", "rules"])
        run(Self.pfctl, ["-a", Self.anchor, "-F", "Tables"])
        if let saved = try? String(contentsOfFile: Self.tokenFile, encoding: .utf8) {
            let parts = saved.split(separator: " ")
            if parts.count == 2, parts[0] == Self.bootID() { run(Self.pfctl, ["-X", String(parts[1])]) }
            try? FileManager.default.removeItem(atPath: Self.tokenFile)
        }
        if rulesPresent() { throw FirewallError(description: "could not remove the rules: \(result.output)") }
    }

    /// pf forgets its tokens when the Mac restarts.
    private static func bootID() -> String {
        var size = 0
        sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0)
        var buffer = [CChar](repeating: 0, count: max(size, 1))
        sysctlbyname("kern.bootsessionuuid", &buffer, &size, nil, 0)
        return String(cString: buffer)
    }
}
