import AppKit
import SwiftUI
import UniformTypeIdentifiers

enum Page: String, CaseIterable {
    case home = "Connection", inspector = "Network Inspector", settings = "Settings"
}

enum Appearance: String, CaseIterable {
    case system = "System", light = "Light", dark = "Dark"

    var scheme: ColorScheme? {
        switch self {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }
}

enum ConnectionAction: Equatable {
    case connect(String), disconnect(String), disconnectExternalWarp, openWarp
}

@MainActor
final class AppModel: ObservableObject {
    @Published var page: Page = .home
    @Published var inspectorSection = "Overview"
    @Published var appearance = Appearance(rawValue: UserDefaults.standard.string(forKey: "vpnctl-appearance") ?? "") ?? .system
    @Published private(set) var connection: Connection?
    @Published private(set) var report: Report?
    @Published private(set) var changing = false
    @Published private(set) var inspecting = false
    @Published private(set) var error = ""
    @Published private(set) var notice = ""
    @Published var draftMode: String?
    @Published var reveal = false
    @Published var publicAddress = false
    @Published private(set) var export: Data?
    @Published private(set) var baseline: Data?
    private var refreshGeneration = 0
    private var refreshing = false

    var active: String { connection?.activeProvider ?? "" }
    var provider: String { active.isEmpty ? (connection?.provider ?? "warp") : active }
    var providerName: String { provider == "warp" ? "Cloudflare WARP" : "Custom WireGuard" }
    var owned: Bool { provider == "warp" ? (connection?.warp.owned == true) : (connection?.wireguard.owned == true) }
    var reportedMode: Mode? { connection?.modes.first { $0.id == connection?.warp.mode } }
    var selectedMode: Mode? { connection?.modes.first { $0.id == (draftMode ?? connection?.selectedMode) } }
    var blocked: Bool { changing || inspecting || connection == nil }
    var isUp: Bool {
        provider == "warp" ? connection?.warp.status == "connected" : connection?.wireguard.state == "connected"
    }
    var canRequestExternalDisconnect: Bool {
        provider == "warp" && isUp && !owned && connection?.warp.externalControl == true
    }
    var connectionAction: ConnectionAction {
        if canRequestExternalDisconnect { return .disconnectExternalWarp }
        if provider == "warp" && !active.isEmpty && !owned { return .openWarp }
        return isUp ? .disconnect(provider) : .connect(provider)
    }
    var actionTitle: String {
        if changing { return "Working…" }
        switch connectionAction {
        case .connect: return "Connect"
        case .disconnect: return "Disconnect"
        case .disconnectExternalWarp: return "Disconnect WARP…"
        case .openWarp: return "Open Cloudflare WARP"
        }
    }
    var canToggle: Bool {
        guard let connection, !blocked else { return false }
        if provider == "wireguard" {
            if connection.wireguard.state == "unknown" { return false }
            return isUp ? owned : connection.wireguard.ready
        }
        if !active.isEmpty && !owned { return true }
        if connection.warp.locked { return false }
        if isUp { return owned }
        return connection.warp.status == "disconnected" && selectedMode?.supported == true
    }
    var canChooseMode: Bool {
        !blocked && provider == "warp" && connection?.warp.available == true &&
            connection?.warp.locked == false && (active.isEmpty || isUp && owned)
    }
    var statusTitle: String {
        guard let connection else { return "Checking connection" }
        if provider == "wireguard" {
            switch connection.wireguard.state {
            case "connected": return "WireGuard active"
            case "unknown": return "State unavailable"
            default: return "Disconnected"
            }
        }
        switch connection.warp.status {
        case "connected":
            if reportedMode?.traffic == "none" { return "DNS active" }
            if reportedMode?.traffic == "proxy" { return "Proxy active" }
            return reportedMode == nil ? "WARP active" : "Tunnel active"
        case "disconnected": return "Disconnected"
        case "connecting": return "Connecting"
        case "disconnecting": return "Disconnecting"
        case "missing": return "WARP unavailable"
        default: return "State unavailable"
        }
    }
    var statusDetail: String {
        guard let connection else { return "Reading provider status…" }
        if provider == "wireguard" {
            if isUp && !owned { return "This interface is managed outside vpnctl." }
            if !connection.wireguard.message.isEmpty { return connection.wireguard.message }
            return "Routes and DNS follow your WireGuard profile."
        }
        if canRequestExternalDisconnect { return "Started in Cloudflare WARP." }
        if !active.isEmpty && !owned { return "Manage this connection in the Cloudflare WARP app." }
        if !connection.warp.message.isEmpty { return connection.warp.message }
        if connection.warp.locked { return "Your organization manages connection controls." }
        if isUp { return reportedMode?.scope ?? "Operating mode unavailable." }
        return selectedMode.map {
            let scope = $0.scope.hasPrefix("Apps") ? "apps" + $0.scope.dropFirst(4) : $0.scope
            return "When connected, " + scope
        } ?? "Operating mode unavailable."
    }

    func refresh() async {
        guard !changing && !refreshing else { return }
        refreshing = true
        let ticket = refreshGeneration
        defer { refreshing = false }
        do {
            let (reply, _) = try await Bridge.run(["status"])
            guard ticket == refreshGeneration else { return }
            if let snapshot = reply.connection { connection = snapshot }
            if !reply.error.isEmpty { error = reply.error }
        } catch {
            guard ticket == refreshGeneration, connection == nil else { return }
            self.error = error.localizedDescription
        }
    }

    func selectProvider(_ key: String) async { await mutate(["choose", "--provider", key]) }

    func selectMode(_ key: String) async {
        guard canChooseMode else { return }
        if isUp {
            draftMode = key == reportedMode?.id ? nil : key
        } else {
            await mutate(["choose", "--mode", key])
        }
    }

    func applyMode() async {
        guard let draftMode, canChooseMode else { return }
        await mutate(["on", "--provider", "warp", "--mode", draftMode])
    }

    func toggle(expected: ConnectionAction? = nil, confirmExternal: ((String) -> Bool)? = nil) async {
        let action = connectionAction
        if let expected, expected != action {
            error = "The connection changed. Review its current status and try again."
            return
        }
        guard canToggle else { return }
        switch action {
        case .disconnectExternalWarp:
            await disconnectExternalWarp(confirm: confirmExternal ?? confirmDisconnect)
        case .openWarp:
            openWarp()
        case .connect("wireguard"):
            await wireGuardAction("on")
        case .disconnect("wireguard"):
            await wireGuardAction("off")
        case .connect(let provider):
            await mutate(["on", "--provider", provider])
        case .disconnect(let provider):
            await mutate(["off", "--provider", provider])
        }
    }

    private func disconnectExternalWarp(confirm: (String) -> Bool) async {
        begin()
        do {
            let (preview, _) = try await Bridge.run(["preview-external-warp"])
            if let fresh = preview.connection { connection = fresh }
            if !preview.error.isEmpty {
                error = preview.error
            } else if let offer = preview.externalWarp,
                      let mode = connection?.modes.first(where: { $0.id == offer.connection.mode }) {
                if confirm(mode.name) {
                    let (reply, _) = try await Bridge.run(
                        ["disconnect-external-warp"], standardInput: JSONEncoder().encode(offer)
                    )
                    if let fresh = reply.connection { connection = fresh }
                    error = reply.error
                } else {
                    notice = "WARP disconnect canceled."
                }
            } else {
                throw BridgeFailure()
            }
        } catch { self.error = error.localizedDescription }
        changing = false
        await refresh()
    }

    private func confirmDisconnect(_ mode: String) -> Bool {
        let alert = NSAlert()
        alert.messageText = "Disconnect Cloudflare WARP?"
        alert.informativeText = "\(mode) is active. Traffic will use the available system routes."
        let cancel = alert.addButton(withTitle: "Cancel")
        cancel.keyEquivalent = "\u{1b}"
        let disconnect = alert.addButton(withTitle: "Disconnect WARP")
        disconnect.keyEquivalent = ""
        NSApp.activate(ignoringOtherApps: true)
        return alert.runModal() == .alertSecondButtonReturn
    }

    func openWarp() {
        let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.cloudflare.1dot1dot1dot1.macos")
            ?? NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.cloudflare.1dot1dot1.macos")
        if let url {
            NSWorkspace.shared.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration())
        } else if let help = URL(string: "https://developers.cloudflare.com/warp-client/get-started/macos/") {
            NSWorkspace.shared.open(help)
        }
    }

    func importWireGuard() async {
        guard !blocked && connection?.wireguard.state != "connected" else { return }
        let picker = NSOpenPanel()
        picker.title = "Import WireGuard Profile"
        picker.prompt = "Import"
        picker.canChooseDirectories = false
        picker.allowsMultipleSelection = false
        if let conf = UTType(filenameExtension: "conf") { picker.allowedContentTypes = [conf] }
        if picker.runModal() == .OK, let url = picker.url {
            await mutate(["import-wireguard", "--profile", url.path], success: "WireGuard profile saved.")
        }
    }

    func inspect(active: Bool = false, speed: Bool = false) async {
        guard !changing && !inspecting else { return }
        inspecting = true
        error = ""
        defer { inspecting = false }
        var args = ["inspect"]
        if active { args.append("--test") }
        if speed { args.append("--throughput") }
        if reveal { args.append("--local-addresses") }
        if publicAddress && (active || speed) { args.append("--public-address") }
        if baseline != nil { args.append("--baseline") }
        do {
            let (reply, data) = try await Bridge.run(args, standardInput: baseline)
            error = reply.error
            if let fresh = reply.report {
                report = fresh
                export = data
            }
        } catch { self.error = error.localizedDescription }
    }

    func saveBaseline() {
        guard let export else { return }
        baseline = export
        notice = "Baseline saved for this session. Refresh after a connection change."
    }

    func clearBaseline() {
        baseline = nil
        notice = ""
        Task { await inspect() }
    }

    func copyReport() {
        guard let export, let text = String(data: export, encoding: .utf8) else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        notice = "Redacted report copied."
    }

    func saveReport() {
        guard let export else { return }
        let picker = NSSavePanel()
        picker.title = "Export Redacted Report"
        picker.nameFieldStringValue = "vpnctl-network-report.json"
        picker.allowedContentTypes = [.json]
        if picker.runModal() == .OK, let url = picker.url {
            do {
                try export.write(to: url, options: .atomic)
                notice = "Redacted report saved."
            } catch { self.error = "The report could not be saved." }
        }
    }

    private func begin() {
        changing = true
        refreshGeneration += 1
        error = ""
        notice = ""
    }

    private func mutate(_ args: [String], success: String = "") async {
        guard !blocked else { return }
        begin()
        do {
            let (reply, _) = try await Bridge.run(args)
            if let fresh = reply.connection { connection = fresh }
            error = reply.error
            if error.isEmpty {
                draftMode = nil
                notice = success
            }
        } catch { self.error = error.localizedDescription }
        changing = false
        await refresh()
    }

    private func wireGuardAction(_ action: String) async {
        begin()
        notice = "Authorize WireGuard in the Terminal window."
        do {
            let result = try Bridge.wireGuardInTerminal(action)
            for _ in 0..<150 {
                if FileManager.default.fileExists(atPath: result.path) {
                    defer { try? FileManager.default.removeItem(at: result.deletingLastPathComponent()) }
                    let reply = try JSONDecoder().decode(Reply.self, from: Data(contentsOf: result))
                    if let fresh = reply.connection { connection = fresh }
                    error = reply.error
                    break
                }
                try await Task.sleep(for: .seconds(1))
            }
            notice = FileManager.default.fileExists(atPath: result.deletingLastPathComponent().path)
                ? "Check the Terminal window if WireGuard is still waiting for authorization." : ""
        } catch { self.error = "WireGuard authorization or status could not be read. Check Terminal." }
        changing = false
        await refresh()
    }
}

@main
struct VpnctlApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        Window("vpnctl", id: "main") {
            Workspace(model: model)
                .frame(minWidth: 570, minHeight: 420)
                .preferredColorScheme(model.appearance.scheme)
                .task {
                    applyAppearance()
                    await model.refresh()
                    while !Task.isCancelled {
                        try? await Task.sleep(for: .seconds(5))
                        if !Task.isCancelled { await model.refresh() }
                    }
                }
                .onChange(of: model.appearance) { _ in
                    #if !REVIEW_FIXTURE
                    UserDefaults.standard.set(model.appearance.rawValue, forKey: "vpnctl-appearance")
                    #endif
                    applyAppearance()
                }
        }
        .defaultSize(width: 650, height: 480)
        .commands {
            CommandGroup(after: .windowArrangement) {
                Button("Refresh Connection") { Task { await model.refresh() } }
                    .keyboardShortcut("r")
            }
        }

        MenuBarExtra {
            MenuControls(model: model)
        } label: {
            Text("vpnctl")
        }
    }

    private func applyAppearance() {
        switch model.appearance {
        case .system: NSApp.appearance = nil
        case .light: NSApp.appearance = NSAppearance(named: .aqua)
        case .dark: NSApp.appearance = NSAppearance(named: .darkAqua)
        }
    }
}

struct MenuControls: View {
    @ObservedObject var model: AppModel
    @Environment(\.openWindow) var openWindow

    var body: some View {
        Text(model.statusTitle)
        Button(model.actionTitle) {
            let expected = model.connectionAction
            Task { await model.toggle(expected: expected) }
        }
        .disabled(!model.canToggle)
        Divider()
        Button("Open vpnctl") { show(.home) }
        Button("Network Inspector") { show(.inspector) }
        Button("Refresh Status") { Task { await model.refresh() } }
        Divider()
        Button("Quit vpnctl") { NSApp.terminate(nil) }.keyboardShortcut("q")
    }

    private func show(_ page: Page) {
        model.page = page
        openWindow(id: "main")
        NSApp.activate(ignoringOtherApps: true)
        Task { await model.refresh() }
    }
}

struct Workspace: View {
    @ObservedObject var model: AppModel

    var body: some View {
        VStack(spacing: 0) {
            Picker("View", selection: $model.page) {
                ForEach(Page.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(maxWidth: 420)
            .padding(.horizontal, 24)
            .padding(.vertical, 14)

            Divider()

            Group {
                switch model.page {
                case .home: HomeView(model: model)
                case .inspector: InspectorView(model: model)
                case .settings: SettingsView(model: model)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)

            if !model.error.isEmpty || !model.notice.isEmpty {
                Divider()
                Text(model.error.isEmpty ? model.notice : model.error)
                    .font(.callout)
                    .foregroundStyle(model.error.isEmpty ? .secondary : .primary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 25)
                    .padding(.vertical, 11)
            }
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .tint(.primary)
        #if REVIEW_FIXTURE
        .task { await captureReview(model) }
        #endif
    }
}

struct HomeView: View {
    @ObservedObject var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 19) {
                HStack(alignment: .top, spacing: 20) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(model.statusTitle).font(.title.weight(.semibold))
                        Text(model.statusDetail)
                            .font(.callout).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 8)
                    Button(model.actionTitle) {
                        let expected = model.connectionAction
                        Task { await model.toggle(expected: expected) }
                    }
                        .buttonStyle(MonochromeButton())
                        .disabled(!model.canToggle)
                }

                VStack(spacing: 0) {
                    Divider()
                    settingRow("Provider", subtitle: model.active.isEmpty ? "Next connection" : "Current connection") {
                        Menu(model.providerName) {
                            Button("Cloudflare WARP") { Task { await model.selectProvider("warp") } }
                            Button("Custom WireGuard") { Task { await model.selectProvider("wireguard") } }
                        }
                        .disabled(model.blocked || !model.active.isEmpty)
                        .fixedSize()
                    }
                    Divider()
                    if model.provider == "warp" {
                        settingRow("WARP mode", subtitle: modeDetail) {
                            HStack {
                                if model.draftMode != nil {
                                    Button("Apply Mode") { Task { await model.applyMode() } }
                                        .disabled(!model.canChooseMode)
                                }
                                Menu(modeTitle) {
                                    ForEach(model.connection?.modes ?? []) { mode in
                                        Button(mode.name) { Task { await model.selectMode(mode.id) } }
                                            .disabled(!mode.supported || !model.canChooseMode)
                                    }
                                }
                                .disabled(model.connection == nil)
                                .fixedSize()
                            }
                        }
                    } else {
                        settingRow("WireGuard profile",
                                   subtitle: model.connection?.wireguard.ready == true ? "Configured" : "Select a profile from your server or provider") {
                            Button("Import Profile…") { Task { await model.importWireGuard() } }
                                .disabled(model.blocked || model.isUp)
                        }
                    }
                    Divider()
                }
                if model.connection?.warp.available == false && model.provider == "warp" {
                    Button("Cloudflare WARP setup") { model.openWarp() }
                }
                Button("Refresh Status") { Task { await model.refresh() } }
            }
            .padding(25)
        }
    }

    private var modeTitle: String {
        if model.isUp && model.draftMode == nil { return model.reportedMode?.name ?? "Unavailable" }
        return model.selectedMode?.name ?? "Unavailable"
    }

    private var modeDetail: String {
        if model.isUp && model.reportedMode?.traffic != "none",
           let protocolName = model.connection?.warp.protocolName, !protocolName.isEmpty {
            return "Tunnel protocol " + protocolName
        }
        return model.isUp ? "Reported by Cloudflare WARP" : "Applies on connect"
    }
}

struct InspectorView: View {
    @ObservedObject var model: AppModel
    private var group: String { model.inspectorSection }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 5) {
                    Text("Network Inspector").font(.title2.weight(.semibold))
                    Text("Tests send small requests to Cloudflare.")
                        .font(.callout).foregroundStyle(.secondary)
                }
                Spacer()
                Button("Refresh") { Task { await model.inspect() } }
                    .disabled(model.inspecting || model.changing)
                Button("Run Tests") {
                    model.inspectorSection = "Tests"
                    Task { await model.inspect(active: true) }
                }
                .buttonStyle(MonochromeButton(compact: true))
                .disabled(model.inspecting || model.changing)
            }

            Picker("Section", selection: $model.inspectorSection) {
                ForEach(["Overview", "Interfaces", "DNS and proxy", "Tests", "Compare"], id: \.self) {
                    Text($0).tag($0)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()

            if group == "Tests" {
                HStack {
                    Toggle("Include public address and network", isOn: $model.publicAddress).font(.callout)
                    Spacer()
                    Button("Download Test (256 KiB)") { Task { await model.inspect(active: true, speed: true) } }
                        .disabled(model.inspecting || model.changing)
                }
            } else if group == "Compare" {
                HStack {
                    Button("Save Baseline") { model.saveBaseline() }
                        .disabled(model.export == nil || model.inspecting)
                    Button("Clear Baseline") { model.clearBaseline() }
                        .disabled(model.baseline == nil || model.inspecting)
                }
            }

            Divider()
            Group {
                if model.report == nil || current.isEmpty {
                    Text(model.report == nil
                         ? model.inspecting ? "Reading the network…" : "Refresh to read the current network."
                         : "Save a baseline and refresh after a connection change.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .padding(.top, 8)
                } else {
                    ScrollView {
                        LazyVStack(spacing: 0) {
                            ForEach(current) { row in
                                EvidenceView(row: row)
                                Divider()
                            }
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)

            Divider()
            HStack {
                Toggle("Show local addresses", isOn: $model.reveal)
                    .font(.callout)
                    .disabled(model.inspecting)
                    .onChange(of: model.reveal) { _ in Task { await model.inspect() } }
                Spacer()
                if model.inspecting { ProgressView().controlSize(.small) }
                Button("Copy Redacted") { model.copyReport() }.disabled(model.export == nil)
                Button("Export…") { model.saveReport() }.disabled(model.export == nil)
            }
        }
        .padding(.horizontal, 25)
        .padding(.vertical, 17)
        .task { if model.report == nil { await model.inspect() } }
    }

    private var current: [Evidence] {
        (model.report?.rows ?? []).filter { row in
            switch group {
            case "Overview": row.section == "Connection" || row.section == "Routing"
            case "Tests": row.section == "Connectivity tests"
            case "Compare": row.section == "Comparison"
            default: row.section == group
            }
        }
    }
}

struct EvidenceView: View {
    let row: Evidence
    @State private var details = false

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Button {
                details.toggle()
            } label: {
                HStack {
                    Text(row.title).font(.callout.weight(.medium))
                    Spacer()
                    Text(row.state.capitalized)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(details ? "Hide details" : "Details")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.leading, 6)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            Text(row.value).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
            if details {
                Text(row.source + " / " + row.timestamp).font(.caption).foregroundStyle(.secondary)
                if !row.nextStep.isEmpty { Text(row.nextStep).font(.callout) }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 9)
    }
}

struct SettingsView: View {
    @ObservedObject var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("Settings").font(.title2.weight(.semibold)).padding(.bottom, 17)
            Divider()
            settingRow("Appearance") {
                Picker("Appearance", selection: $model.appearance) {
                    ForEach(Appearance.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .labelsHidden()
                .fixedSize()
            }
            Divider()
            settingRow("Cloudflare WARP", subtitle: "Registration and organization settings") {
                Button("Open Cloudflare WARP") { model.openWarp() }
            }
            Divider()
            settingRow("Custom WireGuard", subtitle: "Import a single-peer .conf file") {
                Button("Import Profile…") { Task { await model.importWireGuard() } }
                    .disabled(model.blocked || model.connection?.wireguard.state == "connected")
            }
            Divider()
            Text("WireGuard route changes may prompt for administrator authorization in Terminal.")
                .font(.callout).foregroundStyle(.secondary).padding(.top, 14)
        }
        .padding(25)
    }
}

@ViewBuilder
private func settingRow<Content: View>(_ title: String, subtitle: String? = nil, @ViewBuilder action: () -> Content) -> some View {
    HStack(spacing: 16) {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.body.weight(.medium))
            if let subtitle { Text(subtitle).font(.callout).foregroundStyle(.secondary) }
        }
        Spacer(minLength: 12)
        action()
    }
    .padding(.vertical, 12)
}

struct MonochromeButton: ButtonStyle {
    var compact = false
    @Environment(\.isEnabled) private var enabled
    @Environment(\.colorScheme) private var scheme

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.callout.weight(.semibold))
            .padding(.horizontal, compact ? 13 : 20)
            .padding(.vertical, compact ? 5 : 8)
            .foregroundStyle(scheme == .dark ? Color.black : Color.white)
            .background(Color.primary.opacity(enabled ? (configuration.isPressed ? 0.72 : 0.92) : 0.32),
                        in: RoundedRectangle(cornerRadius: 6))
    }
}
