import Darwin
import Foundation
import SystemConfiguration

/// Keeps the firewall rules in line with what the user asked for and with the
/// state of the VPN. Runs as root under launchd.
///
/// Apps are blocked from the physical network by rules that are always loaded
/// while the switch is on, so nothing here has to be quick for them to be
/// safe. The daemon only adjusts the exceptions: what a VPN client needs, and
/// the local network while a VPN is up.
///
/// With chosen apps only, the rules match the group those apps were started
/// in. If one of them turns up outside the group, the rules for the whole Mac
/// take over until it is gone.
public final class Daemon {
    private let queue = DispatchQueue(label: "vpnswitch", qos: .userInteractive)
    private let firewall: RuleStore
    var findTunnel: () -> String? = { Network.activeTunnel() }
    var listProcesses: () -> [ProcessEntry] = { Processes.all() }
    var findOwner: (String, [ProcessEntry]) -> ProcessEntry? = { Processes.owner(ofTunnel: $0, among: $1) }
    var findResponsible: (pid_t) -> pid_t = Processes.responsible
    var tell: (String, String) -> Void = notify
    private var started = false
    private var sources: [DispatchSourceProtocol] = []
    private var timer: DispatchSourceTimer?
    private var interval: Double = 0

    private var request = Request()
    private var catalog = ClientCatalog(allowed: [])
    private var catalogBuilt = Date()
    private var status = Status()
    private var loadedRules: String?
    private var lastCheck = Date.distantPast

    private var tunnel: String?
    private var owner: ProcessEntry?
    private var clients: [(process: ProcessEntry, role: ClientRole)] = []
    private var clientsListed = Date.distantPast
    /// Servers of running tunnel processes, kept until the process ends.
    private var servers: [ProcessEntry: Set<ClientException>] = [:]

    private var relayChecked = Date.distantPast

    private var tunnelLostAt: Date?
    private var announcedLoss = false

    public convenience init() { self.init(firewall: Firewall()) }

    init(firewall: RuleStore) { self.firewall = firewall }

    public func start() -> Never {
        started = true
        // On termination the rules stay: only `off` opens the network.
        signal(SIGPIPE, SIG_IGN)
        watchRoutes()
        watchRequests()
        queue.async { self.tick() }
        dispatchMain()
    }

    // MARK: Events

    private func watchRoutes() {
        let fd = socket(PF_ROUTE, SOCK_RAW, 0)
        guard fd >= 0 else { return log("cannot watch routes; checking every second instead") }
        _ = fcntl(fd, F_SETFL, O_NONBLOCK)
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self] in
            var buffer = [UInt8](repeating: 0, count: 4096)
            var changed = false
            while true {
                let count = read(fd, &buffer, buffer.count)
                if count <= 0 { break }
                // Byte 3 is the message type. Our own route questions show up here too.
                if count > 3, buffer[3] != UInt8(RTM_GET) { changed = true }
            }
            if changed { self?.tick() }
        }
        source.resume()
        sources.append(source)
    }

    private func watchRequests() {
        let fd = open((Paths.request as NSString).deletingLastPathComponent, O_EVTONLY)
        guard fd >= 0 else { return log("cannot watch for requests; checking regularly instead") }
        let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: .write, queue: queue)
        source.setEventHandler { [weak self] in self?.tick() }
        source.resume()
        sources.append(source)
    }

    private func schedule(every seconds: Double) {
        guard started, seconds != interval else { return }
        interval = seconds
        timer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + seconds, repeating: seconds, leeway: .milliseconds(Int(seconds * 100)))
        timer.setEventHandler { [weak self] in self?.tick() }
        timer.resume()
        self.timer = timer
    }

    // MARK: One round

    func tick(now: Date = Date()) {
        var next = status
        next.error = nil
        do {
            // A missing or damaged file never opens the network.
            if let read = try Request.read(), read != request {
                if read.allowed != request.allowed { rebuildCatalog(read.allowed) }
                request = read
            }
        } catch {
            next.error = "\(error)"
            // Unreadable right from the start: assume the switch was on.
            if status.requestID == nil { request.enabled = true }
        }
        next.requestID = request.id
        next.apps = request.apps

        do {
            if request.enabled || request.guarding {
                let all = request.apps.isEmpty || request.enabled ? [] : listProcesses()
                let uncovered = Apps.uncovered(request.apps, among: all, responsible: findResponsible)
                announceUncovered(uncovered.filter { !next.uncovered.contains($0) })
                next.uncovered = uncovered
                if request.enabled || !uncovered.isEmpty {
                    try coverEverything(&next, now: now)
                } else {
                    try coverGroup(&next, now: now, processes: all)
                }
                if abs(now.timeIntervalSince(relayChecked)) > 30 {
                    relayChecked = now
                    next.lookupRelay = ClientCatalog.lookupRelay(among: listProcesses())
                }
            } else {
                try release(&next)
            }
        } catch {
            next.error = "\(error)"
        }
        publish(next)
    }

    private func release(_ next: inout Status) throws {
        // Also at startup, in case an earlier run left rules behind.
        if loadedRules != nil || status.requestID == nil {
            if loadedRules != nil || firewall.rulesPresent() {
                try firewall.clear()
                log("switch off: traffic is no longer restricted")
            }
        }
        loadedRules = nil
        tunnel = nil
        owner = nil
        servers = [:]
        tunnelLostAt = nil
        announcedLoss = false
        next.coverage = .nothing
        next.uncovered = []
        next.lookupsOpen = false
        next.tunnel = findTunnel()
        next.tunnelOwner = nil
        schedule(every: 2)
    }

    /// Only the programs in the vpnswitch group need the VPN. The one rule
    /// that matters never changes; the rest of the Mac is not touched.
    private func coverGroup(_ next: inout Status, now: Date, processes: [ProcessEntry]) throws {
        let previous = tunnel
        tunnel = findTunnel()
        owner = nil
        servers = [:]
        clients = []
        let extra = Set(Network.interfaces().map(\.name).filter(Network.isTunnel))
        try apply(Rules.groupText(tunnelUp: tunnel != nil, extraTunnels: extra))
        try checkFirewall(now: now)

        let open = request.apps.filter { !Apps.running($0, among: processes).isEmpty }.map(Self.name)
        announce(now: now, lost: previous != nil && tunnel == nil && !open.isEmpty,
                 off: ("VPN is off. \(open.joined(separator: ", ")) blocked", "Everything else now connects without the VPN."),
                 back: ("VPN is back", "Your chosen apps work again."))
        next.coverage = .apps
        next.tunnel = tunnel
        next.tunnelOwner = nil
        next.lookupsOpen = false
        // Without a VPN, notice quickly when a chosen app is opened the wrong way.
        schedule(every: tunnel == nil && !request.apps.isEmpty ? 0.2 : 1)
    }

    private func coverEverything(_ next: inout Status, now: Date) throws {
        let previous = tunnel
        tunnel = findTunnel()

        var policy = Policy()
        policy.tunnelUp = tunnel != nil
        policy.extraTunnels = Set(Network.interfaces().map(\.name).filter(Network.isTunnel))

        if tunnel != previous || loadedRules == nil || status.coverage != .everything {
            if tunnel == nil {
                owner = nil
                // Shut first, look for reconnecting clients right after.
                if previous != nil {
                    try apply(Rules.text(for: policy))
                    log("VPN lost (\(previous!)): internet blocked")
                }
            } else {
                owner = findOwner(tunnel!, listProcesses())
                log("VPN up on \(tunnel!), run by \(owner?.path ?? "an unknown program")")
            }
            clientsListed = .distantPast
        }

        // With a tunnel run by root its packets are matched by user, and
        // nothing has to be looked up. Otherwise follow the clients' sockets.
        let ownerIsRootClient = owner.map { $0.uid == 0 && !$0.path.hasPrefix("/usr/libexec/") } ?? false
        policy.rootMayPass = policy.tunnelUp && (owner == nil || owner!.uid == 0)
        if !(policy.tunnelUp && ownerIsRootClient) {
            followClients(now: now)
            let tunnelAddresses = Set(Network.interfaces().filter { Network.isTunnel($0.name) }.flatMap(\.addresses))
            var exceptions: Set<ClientException> = []
            for (process, role) in clients {
                let needed = Exceptions.needed(by: process, role: role, tunnelAddresses: tunnelAddresses)
                if case .tunnel = role { servers[process, default: []].formUnion(needed.filter { $0.localPort == nil }) }
                exceptions.formUnion(needed)
            }
            for known in servers.values { exceptions.formUnion(known) }
            policy.exceptions = Set(exceptions.sorted { ($0.localPort ?? 0) < ($1.localPort ?? 0) }.prefix(500))
            policy.absorbedUIDs = Set(clients.map(\.process.uid))
        }

        if !policy.tunnelUp {
            let asked = request.lookupsUntil.map { $0 > now && $0 < now.addingTimeInterval(120) } ?? false
            let connecting = clients.contains { process, role in
                role == .tunnel(startsOnConnect: true) && now.timeIntervalSince1970 - Double(process.started) < 30
            }
            policy.lookupsAllowed = asked || connecting
        }

        var plain = Policy()
        plain.tunnelUp = policy.tunnelUp
        plain.rootMayPass = policy.rootMayPass
        try apply(Rules.text(for: policy), fallback: Rules.text(for: plain))
        try checkFirewall(now: now)

        announce(now: now, lost: previous != nil && tunnel == nil,
                 off: ("VPN is off. Internet blocked", "Reconnect your VPN to continue."),
                 back: ("VPN is back", "Your internet works again, through the VPN."))
        next.coverage = .everything
        next.tunnel = tunnel
        next.tunnelOwner = owner.map { ClientCatalog.displayName(of: $0.path) }
        next.lookupsOpen = policy.lookupsAllowed
        schedule(every: policy.tunnelUp && ownerIsRootClient ? 1 : 0.1)
    }

    private func checkFirewall(now: Date) throws {
        guard abs(now.timeIntervalSince(lastCheck)) > 5, let rules = loadedRules else { return }
        lastCheck = now
        try firewall.ensureActive()
        if !firewall.rulesPresent() {
            log("the rules were removed by something else; loading them again")
            loadedRules = nil
            try apply(rules)
        }
    }

    private func apply(_ rules: String, fallback: String? = nil) throws {
        guard rules != loadedRules else { return }
        let isFirst = loadedRules == nil
        do {
            try firewall.load(rules)
            if isFirst { try firewall.ensureActive() }
            loadedRules = rules
        } catch {
            // Whatever was loaded before stays in force. If that was nothing,
            // fall back to the plain rules, which cannot contain anything odd.
            log("\(error)")
            if loadedRules == nil, let fallback {
                try firewall.load(fallback)
                try firewall.ensureActive()
            }
            throw error
        }
    }

    private func followClients(now: Date) {
        if now.timeIntervalSince(catalogBuilt) > 60 { rebuildCatalog(request.allowed) }  // notice newly installed apps
        guard abs(now.timeIntervalSince(clientsListed)) > 0.5 else { return }
        clientsListed = now
        let all = listProcesses()
        clients = all.compactMap { process in
            if process == owner, !process.path.hasPrefix("/usr/libexec/") {
                return (process, .tunnel(startsOnConnect: false))
            }
            return catalog.role(of: process.path, uid: process.uid).map { (process, $0) }
        }
        let running = Set(clients.map(\.process))
        servers = servers.filter { running.contains($0.key) }
    }

    private func rebuildCatalog(_ allowed: [String]) {
        catalog = ClientCatalog(allowed: allowed)
        catalogBuilt = Date()
        clientsListed = .distantPast
    }

    // MARK: Telling the user

    private static func name(_ app: String) -> String { ClientCatalog.displayName(of: app + "/") }

    private func announceUncovered(_ apps: [String]) {
        guard !apps.isEmpty else { return }
        let names = apps.map(Self.name).joined(separator: ", ")
        log("\(names) runs outside the group: covering the whole Mac")
        tell("\(names): not opened through vpnswitch",
             "Until it is closed, the whole Mac needs the VPN. Reopen it with: vpnswitch open")
    }

    private func announce(now: Date, lost: Bool, off: (String, String), back: (String, String)) {
        if tunnel != nil {
            tunnelLostAt = nil
            if announcedLoss {
                announcedLoss = false
                tell(back.0, back.1)
            }
            return
        }
        if lost { tunnelLostAt = now }
        // VPN clients drop the tunnel for a moment when they switch servers.
        if let since = tunnelLostAt, !announcedLoss, now.timeIntervalSince(since) > 2 {
            announcedLoss = true
            tunnelLostAt = nil
            tell(off.0, off.1)
        }
    }

    private static func notify(_ title: String, _ text: String) {
        var uid: uid_t = 0
        guard SCDynamicStoreCopyConsoleUser(nil, &uid, nil) != nil, uid != 0 else { return }
        DispatchQueue.global().async {
            run("/bin/launchctl", ["asuser", "\(uid)", "/usr/bin/sudo", "-u", "#\(uid)", "/usr/bin/osascript",
                                   "-e", "on run argv", "-e",
                                   "display notification (item 2 of argv) with title (item 1 of argv) sound name \"Basso\"",
                                   "-e", "end run", title, text])
        }
    }

    private func publish(_ next: Status) {
        if next.error != status.error, let error = next.error { log(error) }
        guard next != status || !FileManager.default.fileExists(atPath: Paths.status) else { return }
        status = next
        next.write()
    }

    private func log(_ message: String) {
        FileHandle.standardError.write(Data("\(ISO8601DateFormatter().string(from: Date())) \(message)\n".utf8))
    }
}
