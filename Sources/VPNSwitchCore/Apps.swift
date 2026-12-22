import CGuard
import Foundation

/// Apps that may only use the VPN while the rest of the Mac is free.
public enum Apps {
    public static let guardGroup = gid_t(VPNSWITCH_GUARD_GID)

    public struct Problem: Error, CustomStringConvertible { public var description: String }

    /// Accepts a path, a name ("Google Chrome") or an unambiguous part of one ("chrome").
    public static func find(_ name: String, in folders: [String] = standardFolders()) throws -> String {
        if name.contains("/") {
            let path = URL(fileURLWithPath: name).resolvingSymlinksInPath().path
            guard path.hasSuffix(".app"), FileManager.default.fileExists(atPath: path) else {
                throw Problem(description: "There is no app at \(path)")
            }
            return path
        }
        let wanted = name.lowercased().replacingOccurrences(of: ".app", with: "")
        let apps = folders.flatMap { folder in
            ((try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? [])
                .filter { $0.hasSuffix(".app") }.map { "\(folder)/\($0)" }
        }
        func label(_ path: String) -> String { ClientCatalog.displayName(of: path + "/") }
        let exact = apps.filter { label($0).lowercased() == wanted }
        let matches = exact.isEmpty ? apps.filter { label($0).lowercased().contains(wanted) } : exact
        guard let match = matches.first else { throw Problem(description: "There is no app called \"\(name)\"") }
        guard matches.count == 1 else {
            throw Problem(description: "\"\(name)\" could be: " + matches.map(label).joined(separator: ", "))
        }
        return match
    }

    public static func standardFolders() -> [String] {
        let main = ["/Applications", NSHomeDirectory() + "/Applications", "/System/Applications"]
        let inside = ((try? FileManager.default.contentsOfDirectory(atPath: "/Applications")) ?? [])
            .filter { !$0.contains(".") }.map { "/Applications/\($0)" }
        return main + inside
    }

    /// The program to start for an app, or the reason it cannot be covered.
    public static func program(of app: String) throws -> String {
        let info = NSDictionary(contentsOfFile: "\(app)/Contents/Info.plist")
        let name = ClientCatalog.displayName(of: app + "/")
        if (info?["CFBundleIdentifier"] as? String)?.hasPrefix("com.apple.") ?? false {
            throw Problem(description: "\(name) cannot be covered by itself: macOS does the networking of Apple's own apps\n"
                + "in separate system services. Use `vpnswitch on` to cover the whole Mac.")
        }
        guard let executable = info?["CFBundleExecutable"] as? String,
              case let path = "\(app)/Contents/MacOS/\(executable)",
              FileManager.default.isExecutableFile(atPath: path) else {
            throw Problem(description: "\(name) is not a normal Mac app, so it cannot be covered by itself.")
        }
        return path
    }

    public static func running(_ app: String, among processes: [ProcessEntry]) -> [ProcessEntry] {
        processes.filter { $0.path.hasPrefix(app + "/") }
    }

    /// Those of `apps` with a process outside the group: opened from the Dock
    /// instead of through vpnswitch, or using WebKit's networking service.
    static func uncovered(_ apps: [String], among processes: [ProcessEntry],
                          responsible: (pid_t) -> pid_t) -> [String] {
        guard !apps.isEmpty else { return [] }
        return apps.filter { app in
            let own = running(app, among: processes)
            if own.contains(where: { $0.gid != guardGroup }) { return true }
            guard !own.isEmpty else { return false }
            let pids = Set(own.map(\.pid))
            return processes.contains {
                $0.gid != guardGroup && $0.path.hasSuffix("/com.apple.WebKit.Networking")
                    && pids.contains(responsible($0.pid))
            }
        }
    }
}
