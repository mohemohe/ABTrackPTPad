import Foundation
import AppKit
import IOKit.hid
import ApplicationServices
import ServiceManagement
import Combine

/// Runs the engine and exposes permission / device state to the UI.
@MainActor
final class StatusModel: ObservableObject {
    @Published private(set) var accessibility = false
    @Published private(set) var inputMonitoring = false
    @Published private(set) var device: DeviceState = .disconnected
    @Published private var proxyBatteryPercent: Int?
    @Published private(set) var lastReport: Date?
    @Published private(set) var reportsPerSecond = 0
    @Published private(set) var hidError: String?
    @Published var lastDiagnosticsURL: URL?
    @Published var lastError: String?

    private let settings: Settings
    private let diagnostics = Diagnostics()
    private let engine: GestureEngine
    private var hid: HIDDevice?
    private var usingProxy = false
    private var proxyCount = 0
    private var proxyLastReport: Date?
    private lazy var receiver = ProxyReceiver(onReport: { [weak self] report, time in
        self?.proxyInput(report, time: time)
    }, onConnection: { [weak self] connected in
        guard let self, self.usingProxy else { return }
        self.device = connected ? .connected(ptp: false) : .disconnected
        if !connected { self.proxyBatteryPercent = nil }
        Log.write(connected ? "Proxy session connected" : "Proxy session disconnected")
    }, onBattery: { [weak self] percent in
        guard let self, self.proxyBatteryPercent != percent else { return }
        self.proxyBatteryPercent = percent
    }, onReset: { [weak self] in
        self?.engine.cancelInput()
    }, onError: { [weak self] error in
        self?.hidError = error
        if let error { Log.write(error) }
    })
    private var timer: Timer?
    private var lastCount = 0
    private var cancellables = Set<AnyCancellable>()

    init(settings: Settings) {
        self.settings = settings
        engine = GestureEngine(settings: settings, sink: CGEventSink())
        Log.write("ABTrackPTPad \(Bundle.main.infoDictionary?["CFBundleShortVersionString"] ?? "") starting")
        refreshPermissions()
        settings.$proxyConfiguration
            .removeDuplicates()
            .sink { [weak self] config in self?.configureInput(config) }
            .store(in: &cancellables)
        NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)
            .sink { [weak self] _ in self?.stopInput() }
            .store(in: &cancellables)

        let t = Timer(timeInterval: 1, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.tick() }
        }
        RunLoop.main.add(t, forMode: .common)   // keep updating while a menu is open
        timer = t
        settings.$recordDiagnostics
            .sink { [weak self] on in self?.diagnostics.enabled = on }
            .store(in: &cancellables)
        settings.$launchAtLogin
            .dropFirst()
            .sink { [weak self] on in self?.setLaunchAtLogin(on) }
            .store(in: &cancellables)
    }

    private func stopInput() {
        hid?.stop()
        hid = nil
        if usingProxy { receiver.stop() }
        engine.cancelInput()
    }

    private func configureInput(_ config: ProxyConfiguration) {
        stopInput()
        usingProxy = config.enabled
        device = .disconnected
        proxyBatteryPercent = nil
        hidError = nil
        lastReport = nil
        lastCount = 0
        reportsPerSecond = 0
        proxyLastReport = nil
        proxyCount = 0
        requestPermissions()
        if config.enabled {
            Log.write("UDP proxy selected, port \(config.port), accessibility=\(accessibility)")
            receiver.start(port: config.port, key: config.keyData ?? Data())
        } else {
            let direct = HIDDevice(engine: engine, diagnostics: diagnostics) { [weak self] state in
                self?.device = state
            }
            hid = direct
            direct.start()
        }
    }

    private func proxyInput(_ report: [UInt8], time: TimeInterval) {
        if device != .connected(ptp: true) {
            device = .connected(ptp: true)
            Log.write("Proxy digitizer reports active (Report 2, \(report.count) bytes)")
        }
        proxyLastReport = Date()
        proxyCount += 1
        if diagnostics.enabled { diagnostics.record(id: 2, bytes: [2] + report) }
        if accessibility { engine.handleReport(report, time: time) }
    }

    private func tick() {
        let hadAccessibility = accessibility
        refreshPermissions()
        // macOS does not apply a newly granted HID permission to an already-running process:
        // IOHIDManagerOpen keeps failing until the app is relaunched. Do that automatically.
        if hadAccessibility && !accessibility { engine.cancelInput() }
        if !usingProxy && !hadAccessibility && accessibility && device == .noPermission {
            Log.write("permission granted while running — relaunching")
            relaunch()
            return
        }
        lastReport = hid?.lastReport ?? proxyLastReport
        if let hid { hidError = hid.openError }
        let count = hid?.reportCount ?? proxyCount
        reportsPerSecond = count - lastCount
        lastCount = count
    }

    private func refreshPermissions() {
        accessibility = AXIsProcessTrusted()
        inputMonitoring = IOHIDCheckAccess(kIOHIDRequestTypeListenEvent) == kIOHIDAccessTypeGranted
    }

    /// Shows the system prompts and creates the entries in System Settings.
    func requestPermissions() {
        _ = AXIsProcessTrustedWithOptions(["AXTrustedCheckOptionPrompt": true] as CFDictionary)
        if !usingProxy { _ = IOHIDRequestAccess(kIOHIDRequestTypeListenEvent) }
        refreshPermissions()
    }

    func openSystemSettings(_ pane: String) {
        // pane: "Privacy_Accessibility" or "Privacy_ListenEvent"
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?\(pane)") {
            NSWorkspace.shared.open(url)
        }
    }

    func saveDiagnostics() {
        do {
            lastDiagnosticsURL = try diagnostics.save()
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }
    }

    private func relaunch() {
        let url = Bundle.main.bundleURL
        let config = NSWorkspace.OpenConfiguration()
        config.createsNewApplicationInstance = true
        NSWorkspace.shared.openApplication(at: url, configuration: config) { _, _ in
            DispatchQueue.main.async { NSApp.terminate(nil) }
        }
    }

    private func setLaunchAtLogin(_ on: Bool) {
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
            lastError = nil
        } catch {
            lastError = L("Failed to set launch at login: %@", error.localizedDescription)
        }
    }

    var launchAtLoginEffective: Bool { SMAppService.mainApp.status == .enabled }

    var batteryLevelText: String? {
        guard usingProxy, case .connected = device else { return nil }
        return proxyBatteryPercent?.formatted(.percent) ?? L("Unavailable")
    }

    var summary: String {
        if usingProxy {
            if !accessibility { return L("Proxy: accessibility permission required") }
            switch device {
            case .connected(ptp: true): return L("Proxy: receiving trackpad input")
            case .connected(ptp: false): return L("Proxy connected: touch the trackpad")
            default: return L("Proxy: waiting for Raspberry Pi")
            }
        }
        switch device {
        case .noPermission: return L("Permission required")
        case .disconnected: return L("Trackpad: not connected")
        case .connected(ptp: false): return L("Trackpad: connected (mouse mode)")
        case .connected(ptp: true): return L("Trackpad: active")
        }
    }
}
