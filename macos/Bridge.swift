import AppKit
import Foundation

struct Mode: Codable, Identifiable {
    let id: String
    let name: String
    let scope: String
    let traffic: String
    let dns: String
    let supported: Bool
}

struct Warp: Codable {
    let status: String
    let mode: String
    let protocolName: String
    let locked: Bool
    let owned: Bool
    let available: Bool
    let externalControl: Bool
    let message: String

    enum CodingKeys: String, CodingKey {
        case status, mode, locked, owned, available, message
        case protocolName = "protocol"
        case externalControl = "external_control"
    }
}

struct WireGuard: Codable {
    let state: String
    let ready: Bool
    let message: String
    let owned: Bool
}

struct Connection: Codable {
    let provider: String
    let selectedMode: String
    let activeProvider: String
    let warp: Warp
    let wireguard: WireGuard
    let modes: [Mode]

    enum CodingKeys: String, CodingKey {
        case provider, warp, wireguard, modes
        case selectedMode = "selected_mode"
        case activeProvider = "active_provider"
    }
}

struct Evidence: Decodable, Identifiable {
    let id: String
    let section: String
    let title: String
    let state: String
    let value: String
    let source: String
    let timestamp: String
    let nextStep: String

    enum CodingKeys: String, CodingKey {
        case id, section, title, state, value, source, timestamp
        case nextStep = "next_step"
    }
}

struct Report: Decodable {
    let schema: Int
    let timestamp: String
    let redacted: Bool
    var rows: [Evidence]
}

struct ExternalWarpOffer: Codable {
    struct Session: Codable {
        let mode: String
        let protocolName: String
        let revision: String

        enum CodingKeys: String, CodingKey {
            case mode, revision
            case protocolName = "protocol"
        }
    }

    let connection: Session
    let issuedAt: Double

    enum CodingKeys: String, CodingKey {
        case connection
        case issuedAt = "issued_at"
    }
}

struct Reply: Decodable {
    let connection: Connection?
    let report: Report?
    let externalWarp: ExternalWarpOffer?
    let error: String

    enum CodingKeys: String, CodingKey {
        case connection, report, error
        case externalWarp = "external_warp"
    }
}

struct BridgeFailure: LocalizedError {
    var errorDescription: String? { "vpnctl could not read the connection service. Close and reopen the app if the problem persists." }
}

enum Bridge {
    static var python: URL? {
        Bundle.main.resourceURL?.appendingPathComponent("Runtime/bin/python3.12")
    }

    static let pythonArguments = ["-I", "-B", "-m", "vpnctl.desktop"]
    static let systemPath = "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/local/sbin:/usr/bin:/bin:/usr/sbin:/sbin"

    static func run(_ args: [String], standardInput: Data? = nil) async throws -> (Reply, Data?) {
        try await Task.detached(priority: .userInitiated) {
            guard let python else { throw BridgeFailure() }
            let process = Process()
            process.executableURL = python
            process.arguments = pythonArguments + args
            process.currentDirectoryURL = URL(fileURLWithPath: "/", isDirectory: true)
            process.environment = [
                "PATH": systemPath,
                "HOME": FileManager.default.homeDirectoryForCurrentUser.path,
                "LC_ALL": "C",
            ]
            #if REVIEW_FIXTURE
            if let tool = ProcessInfo.processInfo.environment["VPNCTL_FIXTURE_BRIDGE"] {
                process.executableURL = python
                process.arguments = ["-I", "-B", tool] + args
            }
            #endif
            let pipe = Pipe()
            let input = Pipe()
            process.standardOutput = pipe
            process.standardError = FileHandle.nullDevice
            process.standardInput = standardInput == nil ? FileHandle.nullDevice : input
            try process.run()
            DispatchQueue.global().asyncAfter(deadline: .now() + 95) {
                if process.isRunning { process.terminate() }
            }
            if let standardInput {
                try input.fileHandleForWriting.write(contentsOf: standardInput)
                try input.fileHandleForWriting.close()
            }
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            guard data.count <= 524288,
                  let root = try JSONSerialization.jsonObject(with: data) as? [String: Any]
            else { throw BridgeFailure() }
            var export: Data?
            if let report = root["report"] as? [String: Any] {
                if report["redacted"] as? Bool == true {
                    export = try JSONSerialization.data(withJSONObject: report, options: [.prettyPrinted, .sortedKeys])
                }
            }
            return (try JSONDecoder().decode(Reply.self, from: data), export)
        }.value
    }

    static func wireGuardInTerminal(_ action: String) throws -> URL {
        guard let python else { throw BridgeFailure() }
        let temp = FileManager.default.temporaryDirectory
            .appendingPathComponent("vpnctl-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: temp, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        let launcher = temp.appendingPathComponent("WireGuard.command")
        let result = temp.appendingPathComponent("result.json")

        func quote(_ value: String) -> String {
            "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
        }

        let arguments = ([python.path] + pythonArguments + [action, "--provider", "wireguard"])
            .map(quote).joined(separator: " ")
        let script = """
        #!/bin/sh
        umask 077
        cd /
        export PATH=\(quote(systemPath))
        export HOME=\(quote(FileManager.default.homeDirectoryForCurrentUser.path))
        printf '%s\\n' 'vpnctl WireGuard may ask for your administrator password.'
        /bin/rm -f \(quote(launcher.path))
        \(arguments) > \(quote(result.path + ".pending"))
        code=$?
        /bin/mv \(quote(result.path + ".pending")) \(quote(result.path))
        if [ "$code" = "0" ]; then
            printf '%s\\n' 'WireGuard status updated. You can close this window.'
        else
            printf '%s\\n' 'WireGuard could not confirm the change. See the vpnctl window.'
        fi
        exit "$code"
        """
        guard FileManager.default.createFile(atPath: launcher.path, contents: Data(script.utf8),
                                             attributes: [.posixPermissions: 0o700])
        else { throw BridgeFailure() }
        let terminal = URL(fileURLWithPath: "/System/Applications/Utilities/Terminal.app")
        NSWorkspace.shared.open([launcher], withApplicationAt: terminal,
                                configuration: NSWorkspace.OpenConfiguration(), completionHandler: nil)
        return result
    }
}
