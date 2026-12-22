import Foundation
import VPNSwitchCore

setvbuf(stdout, nil, _IOLBF, 0)

let usage = """
vpnswitch: no connection unless the VPN is on

Whole Mac:
  vpnswitch on             nothing gets out except through a VPN

Only what you choose, the rest of the Mac stays free:
  vpnswitch open APP       open an app that may only use the VPN
                           (a name such as chrome, or a path)
  vpnswitch run COMMAND    the same for a command in the terminal

  vpnswitch off            stop all of this
  vpnswitch                show the current state
  vpnswitch test           try to get out around the VPN

If a VPN cannot connect while the whole Mac is covered:
  vpnswitch lookups        allow name lookups for 60 seconds
  vpnswitch allow PATH     treat this app or program as a VPN client
  vpnswitch disallow PATH
"""

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}

func names(_ apps: [String]) -> String {
    apps.map { ClientCatalog.displayName(of: $0 + "/") }.joined(separator: ", ")
}

func daemonStatus() -> Status {
    guard let status = Status.read() else {
        fail("The vpnswitch service is not running. Install it with ./install.sh (see README.md).")
    }
    return status
}

func currentRequest() -> Request { ((try? Request.read()) ?? nil) ?? Request() }

/// Changes the request and waits until the daemon has carried it out.
@discardableResult
func submit(_ change: (inout Request) -> Void) -> Status {
    _ = daemonStatus()
    var request = currentRequest()
    change(&request)
    request.id = UUID().uuidString
    do { try request.write() } catch { fail("Cannot save the request: \(error.localizedDescription)") }
    let deadline = Date().addingTimeInterval(8)
    while Date() < deadline {
        if let status = Status.read(), status.requestID == request.id {
            if let error = status.error { fail("The service reported a problem: \(error)") }
            return status
        }
        usleep(50_000)
    }
    fail("The service did not answer. Its log is /var/log/vpnswitch.log")
}

/// Real replies from the internet, not just an open connection: a VPN client
/// may accept connections itself before it knows whether the server answers.
func internetWorks(within seconds: Double) -> Bool {
    let done = DispatchSemaphore(value: 0)
    let configuration = URLSessionConfiguration.ephemeral
    configuration.timeoutIntervalForRequest = seconds
    configuration.waitsForConnectivity = false
    let session = URLSession(configuration: configuration)
    for address in ["https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204"] {
        session.dataTask(with: URL(string: address)!) { _, response, _ in
            if (response as? HTTPURLResponse)?.statusCode == 204 { done.signal() }
        }.resume()
    }
    defer { session.invalidateAndCancel() }
    return done.wait(timeout: .now() + seconds) == .success
}

func describe(_ status: Status) {
    switch status.coverage {
    case .everything where status.uncovered.isEmpty: print("Covered:   the whole Mac")
    case .everything: print("Covered:   the whole Mac, because of \(names(status.uncovered)) (see below)")
    case .apps where status.apps.isEmpty: print("Covered:   commands started with `vpnswitch run`")
    case .apps: print("Covered:   \(names(status.apps))")
    case .nothing: print("Covered:   nothing, the switch is off")
    }
    print("VPN:       " + (status.tunnel.map {
        "connected (\([status.tunnelOwner, $0].compactMap { $0 }.joined(separator: ", ")))"
    } ?? "not connected"))
    if status.coverage != .nothing {
        print("Internet:  " + (status.tunnel != nil ? "only through the VPN" : "BLOCKED until a VPN connects")
            + (status.coverage == .apps ? "; the rest of the Mac is not restricted" : ""))
    }
    if !status.uncovered.isEmpty {
        print("Note:      \(names(status.uncovered)) runs without its own protection, so everything is covered for now.")
        print("           Quit it, then open it with: vpnswitch open \"\(names([status.uncovered[0]]))\"")
    }
    if status.lookupsOpen { print("Note:      name lookups are open for a moment so the VPN can connect") }
    if status.coverage == .everything, status.tunnel != nil, Network.lookupsNeedLocalNetwork() {
        print("Warning:   your DNS server is on the local network. Lookups to it go around the VPN, so they are")
        print("           blocked. Set another one (for example 1.1.1.1) in System Settings > Network > Details > DNS.")
    }
    if let error = status.error { print("Problem:   \(error)") }
}

// MARK: Leak test

let attempts: [(name: String, transport: Transport, address: String, port: UInt16)] = [
    ("web connection to 1.1.1.1", .tcp, "1.1.1.1", 443),
    ("web connection to 8.8.8.8", .tcp, "8.8.8.8", 443),
    ("name lookup at 1.1.1.1", .udp, "1.1.1.1", 53),
    ("name lookup at 8.8.8.8", .udp, "8.8.8.8", 53),
]

/// One letter per attempt: b(locked) or r(eached).
func probe(through interface: String) -> String {
    attempts.map {
        Network.attemptDirect($0.transport, to: $0.address, port: $0.port, through: interface) == .blocked ? "b" : "r"
    }.joined()
}

/// The same from inside the group, as a covered app would experience it.
func probeInGroup(through interface: String) -> String {
    let own = Bundle.main.executablePath ?? CommandLine.arguments[0]
    let result = run(Paths.guardTool, ["run", own, "probe", interface])
    let letters = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
    guard result.status == 0, letters.count == attempts.count else { fail("The test did not run: \(result.output)") }
    return letters
}

// MARK: Chosen programs

/// Loads the group's rules, and proves that they work before anything starts.
func coverGroup(adding app: String?) {
    let status = submit { request in
        request.guarding = true
        if let app, !request.apps.contains(app) { request.apps.append(app) }
    }
    guard status.coverage != .nothing else { fail("The rules are not active; nothing was started.") }
    if let interface = Network.physicalInterface()?.name,
       zip(attempts, probeInGroup(through: interface)).contains(where: { $0.transport == .tcp && $1 == "r" }) {
        fail("A test connection got out around the VPN, so nothing was started. See: vpnswitch test")
    }
}

func open(_ name: String, arguments: [String]) {
    let app: String, program: String
    do {
        app = try Apps.find(name)
        program = try Apps.program(of: app)
    } catch { fail("\(error)") }
    let label = names([app])

    let running = Apps.running(app, among: Processes.all())
    if running.contains(where: { $0.gid != Apps.guardGroup }) {
        fail("\(label) is already open. A running app cannot be covered afterwards: quit it, then try again.")
    }
    coverGroup(adding: app)
    if running.isEmpty {
        let result = run(Paths.guardTool, ["open", program] + arguments)
        guard result.status == 0 else { fail("Could not open \(label): \(result.output)") }
    } else {
        run("/usr/bin/open", ["-a", app] + arguments)
    }
    // Long enough for the daemon to see how the app really runs.
    sleep(3)
    let status = daemonStatus()
    if Apps.running(app, among: Processes.all()).isEmpty { print("\(label) closed again right away.") }
    describe(status)
}

let arguments = Array(CommandLine.arguments.dropFirst())
switch (arguments.first ?? "status", arguments.count) {
case ("status", 0...1):
    describe(daemonStatus())

case ("on", 1):
    let before = daemonStatus()
    if currentRequest().enabled && before.coverage == .everything {
        describe(before)
        break
    }
    let worked = before.tunnel != nil && internetWorks(within: 8)
    var status = submit { $0.enabled = true }
    if worked {
        // The rules must never be what breaks a working VPN.
        var works = false
        for _ in 0..<3 where !works { works = internetWorks(within: 6) }
        if !works {
            submit { $0.enabled = false }
            fail("The internet stopped working through the VPN with the switch on, so it is OFF again.\n"
                + "Details: /var/log/vpnswitch.log")
        }
        status = daemonStatus()
    }
    describe(status)

case ("off", 1):
    let status = submit {
        $0.enabled = false
        $0.guarding = false
        $0.apps = []
    }
    describe(status)
    let left = Set(Processes.all().filter { $0.gid == Apps.guardGroup }.map { ClientCatalog.displayName(of: $0.path) })
    if !left.isEmpty { print("Note:      still open, and no longer protected: \(left.sorted().joined(separator: ", "))") }

case ("open", 2...):
    open(arguments[1], arguments: Array(arguments.dropFirst(2)))

case ("run", 2...):
    coverGroup(adding: nil)
    let command = [Paths.guardTool] + arguments
    var pointers = command.map { strdup($0) } + [nil]
    execv(command[0], &pointers)
    fail("Could not start \(command[0]): \(String(cString: strerror(errno)))")

case ("lookups", 1):
    let status = submit { $0.lookupsUntil = Date().addingTimeInterval(60) }
    print(status.lookupsOpen ? "Name lookups are open for 60 seconds. Connect your VPN now."
        : "Nothing to do: name lookups are only blocked while the whole Mac is covered and no VPN is connected.")

case ("allow", 2), ("disallow", 2):
    let path = URL(fileURLWithPath: arguments[1]).standardizedFileURL.path
    let adding = arguments[0] == "allow"
    if adding && !FileManager.default.fileExists(atPath: path) { fail("There is nothing at \(path)") }
    submit { request in
        request.allowed.removeAll { $0 == path }
        if adding { request.allowed.append(path) }
    }
    print(adding ? "\(path) may now use the network directly, like a VPN client." : "\(path) is no longer allowed.")

case ("test", 1):
    let status = daemonStatus()
    guard status.coverage != .nothing else {
        fail("Turn the switch on first: this test tries to get out around the VPN, and with the switch off it would.")
    }
    guard let interface = Network.physicalInterface()?.name else { fail("There is no network connection to test.") }
    print("Trying to get out directly through \(interface), as "
        + (status.coverage == .apps ? "a covered app" : "an app") + " does when the VPN is gone:")
    let results = status.coverage == .apps ? probeInGroup(through: interface) : probe(through: interface)
    var leaked = false, relayed = false
    for (attempt, result) in zip(attempts, results) {
        var word = "blocked"
        if result == "r" {
            // The program's own packet was blocked, but the proxy took the
            // question and asked it again as a system service.
            if attempt.transport == .udp, status.lookupRelay != nil, status.coverage == .apps || status.tunnel != nil {
                word = "relayed"
                relayed = true
            } else {
                word = "GOT OUT"
                leaked = true
            }
        }
        print("  \(word)  \(attempt.name)")
    }
    if status.tunnel != nil {
        print("Through the VPN:\n  \(internetWorks(within: 10) ? "works  " : "NO ANSWER")  web request")
    }
    if relayed, let relay = status.lookupRelay {
        print("\nrelayed: \(relay) resends name lookups as a system service.")
        print(status.coverage == .apps
            ? "Lookups of covered apps are not blocked; their connections are. See Limits in README.md."
            : "Normal lookups still go through the VPN; this one asked for \(interface) on purpose. System services may\n"
                + "use the network directly while a VPN is up, because VPN clients do. Without a VPN this is blocked too.")
    }
    if leaked { fail("\nSomething got out around the VPN.") }

case ("probe", 2):  // used by `test`, inside the group
    print(probe(through: arguments[1]))

case ("daemon", 1):
    guard getuid() == 0 else { fail("The service is started by launchd, as root.") }
    Daemon().start()

case ("clear", 1):  // used by uninstall.sh
    guard getuid() == 0 else { fail("Run this with sudo.") }
    do { try Firewall().clear() } catch { fail("\(error)") }

case ("help", _), ("-h", _), ("--help", _):
    print(usage)

default:
    fail(usage)
}
