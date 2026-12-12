#if REVIEW_FIXTURE
import AppKit

@MainActor
func captureReview(_ model: AppModel) async {
    let env = ProcessInfo.processInfo.environment
    guard env["VPNCTL_FIXTURE_BRIDGE"] != nil, let folder = env["VPNCTL_CAPTURE_DIRECTORY"] else { return }
    let output = URL(fileURLWithPath: folder, isDirectory: true)
    do {
        func require(_ condition: Bool, _ stage: String) throws {
            guard condition else { throw NSError(domain: "vpnctl fixture", code: 1, userInfo: [NSLocalizedDescriptionKey: stage]) }
        }

        for _ in 0..<30 where model.connection == nil {
            await model.refresh()
            try await Task.sleep(for: .milliseconds(100))
        }
        try require(model.canToggle && model.actionTitle == "Connect", "Connect action enabled")
        try require(model.connection?.modes.filter(\.supported).count == 7, "Seven mode options")
        model.appearance = .light
        try await snapshotWindow("app-light.png", output)
        model.appearance = .dark
        try await snapshotWindow("app-dark.png", output)
        await model.toggle()
        try require(model.isUp && model.owned && model.actionTitle == "Disconnect", "Connected from window action")

        for mode in model.connection?.modes ?? [] {
            await model.selectMode(mode.id)
            if model.draftMode != nil { await model.applyMode() }
            try require(model.reportedMode?.id == mode.id, "Mode readback: " + mode.id)
        }
        await model.selectMode("warp+doh")
        await model.applyMode()
        model.page = .inspector
        await model.inspect()
        for _ in 0..<20 where model.report == nil {
            try await Task.sleep(for: .milliseconds(100))
        }
        try require(model.report?.rows.contains { $0.id == "default-v6" } == true && model.export != nil,
                    "Inspector displayed a redacted report")
        try await snapshotWindow("network-inspector.png", output)
        model.appearance = .light
        model.inspectorSection = "Interfaces"
        try require(model.report?.rows.contains { $0.id == "counters-0" } == true, "Interface counter evidence")
        try await snapshotWindow("network-interfaces.png", output)
        model.saveBaseline()
        model.page = .home
        await model.toggle()
        try require(!model.isUp && model.actionTitle == "Connect", "Disconnect readback")
        try require(model.selectedMode?.id == "warp+doh", "Mode retained after disconnect")
        await model.inspect()
        try require(model.report?.rows.contains { $0.id == "compare-warp-state" && $0.value == "Changed since baseline" } == true,
                    "Redacted before/after comparison")
        _ = try await Bridge.run(["fixture-external-on"])
        await model.refresh()
        try require(model.canRequestExternalDisconnect && model.actionTitle == "Disconnect WARP…",
                    "External session has its own action")
        try await snapshotWindow("app-external-warp.png", output)
        var offeredMode = ""
        await model.toggle(confirmExternal: { mode in
            offeredMode = mode
            return false
        })
        try require(offeredMode == "Traffic and DNS (UDP)" && model.isUp && !model.owned,
                    "Cancel leaves the external connection active")
        await model.toggle(confirmExternal: { $0 == offeredMode })
        try require(!model.isUp && model.actionTitle == "Connect",
                    "Confirmed external disconnect read back as disconnected")
        await model.toggle(expected: .disconnectExternalWarp)
        try require(!model.isUp && model.error.contains("changed"),
                    "A stale Disconnect click never starts a connection")
        await model.toggle()
        try require(model.isUp && model.owned && model.actionTitle == "Disconnect",
                    "Normal Connect takes over the next connection")
        await model.toggle()
        try require(!model.isUp, "Normal Disconnect remains one action")
        try "Seven modes, both appearances, inspector comparison, and external WARP confirm/cancel passed.\n"
            .write(to: output.appendingPathComponent("native-check.txt"), atomically: true, encoding: .utf8)
    } catch {
        try? ("Failure: " + error.localizedDescription + "\n")
            .write(to: output.appendingPathComponent("native-check.txt"), atomically: true, encoding: .utf8)
    }
    NSApp.terminate(nil)
}

@MainActor
private func snapshotWindow(_ name: String, _ output: URL) async throws {
    try await Task.sleep(for: .milliseconds(550))
    guard let window = NSApp.windows.first(where: { $0.title == "vpnctl" && $0.isVisible }),
          let view = window.contentView else { throw BridgeFailure() }
    view.layoutSubtreeIfNeeded()
    window.displayIfNeeded()
    guard let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { throw BridgeFailure() }
    view.cacheDisplay(in: view.bounds, to: bitmap)
    guard let png = bitmap.representation(using: .png, properties: [:]) else { throw BridgeFailure() }
    try png.write(to: output.appendingPathComponent(name), options: .atomic)
}
#endif
