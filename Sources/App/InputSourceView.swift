import SwiftUI
import CryptoKit
import AppKit

struct InputSourceView: View {
    @EnvironmentObject private var settings: Settings
    @State private var proxyEnabled = false
    @State private var portText = ""
    @State private var keyText = ""
    @State private var copied = false

    private var port: UInt16? {
        guard let port = UInt16(portText), port != 0 else { return nil }
        return port
    }

    private var candidate: ProxyConfiguration? {
        if !proxyEnabled {
            var local = settings.proxyConfiguration
            local.enabled = false
            return local
        }
        guard let port, let key = ProxyConfiguration.decodeKey(keyText) else { return nil }
        return ProxyConfiguration(enabled: true, port: port, keyData: key)
    }

    var body: some View {
        Form {
            Section {
                Picker(L("Trackpad connection"), selection: $proxyEnabled) {
                    Text(L("Direct to this Mac")).tag(false)
                    Text(L("Linux UDP proxy")).tag(true)
                }
            }
            if proxyEnabled {
                Section(L("Linux UDP proxy")) {
                    TextField(L("UDP port"), text: $portText)
                    if port == nil {
                        Text(L("Enter a port from 1 to 65535.")).foregroundStyle(.red)
                    }
                    SecureField(L("Shared key"), text: $keyText)
                    if !keyText.isEmpty && ProxyConfiguration.decodeKey(keyText) == nil {
                        Text(L("The shared key must contain 64 hexadecimal characters.")).foregroundStyle(.red)
                    }
                    HStack {
                        Button(L("Generate key")) {
                            let key = SymmetricKey(size: .bits256)
                            keyText = key.withUnsafeBytes { $0.map { String(format: "%02x", $0) }.joined() }
                        }
                        Button(copied ? L("Copied") : L("Copy key")) {
                            let board = NSPasteboard.general
                            board.clearContents()
                            board.declareTypes([.string, .init("org.nspasteboard.ConcealedType")], owner: nil)
                            copied = board.setString(keyText, forType: .string)
                        }
                        .disabled(ProxyConfiguration.decodeKey(keyText) == nil)
                    }
                    Text(L("Enter the same port and shared key on the Raspberry Pi."))
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            Section {
                Button(L("Apply")) {
                    if let candidate { settings.proxyConfiguration = candidate }
                }
                .disabled(candidate == nil || candidate == settings.proxyConfiguration)
            }
        }
        .formStyle(.grouped)
        .onAppear { load(settings.proxyConfiguration) }
        .onChange(of: settings.proxyConfiguration) { _, configuration in load(configuration) }
        .onChange(of: keyText) { copied = false }
    }

    private func load(_ configuration: ProxyConfiguration) {
        proxyEnabled = configuration.enabled
        portText = String(configuration.port)
        keyText = configuration.keyHex
        copied = false
    }
}
