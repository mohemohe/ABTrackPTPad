import CryptoKit
import Darwin
import Foundation

// swiftc -parse-as-library Sources/Engine/ProxyReceiver.swift Tests/ProxyReceiverTests.swift -o /tmp/proxy-tests
private struct Failure: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

private func check(_ condition: Bool, _ message: String) throws {
    if !condition { throw Failure(message) }
}

private final class DatagramSocket {
    let fd: Int32
    let port: UInt16

    init() throws {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { throw Failure("socket: \(errno)") }
        var address = Self.address(port: 0)
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, length) == 0 && getsockname(fd, $0, &length) == 0
            }
        }
        guard bound else {
            let code = errno
            Darwin.close(fd)
            throw Failure("binding test socket: \(code)")
        }
        self.fd = fd
        self.port = UInt16(bigEndian: address.sin_port)
    }

    deinit { Darwin.close(fd) }

    private static func address(port: UInt16) -> sockaddr_in {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        address.sin_port = port.bigEndian
        return address
    }

    func send(_ data: Data, to port: UInt16) throws {
        var address = Self.address(port: port)
        let count = data.withUnsafeBytes { raw in
            withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, raw.baseAddress, raw.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        try check(count == data.count, "send: \(errno)")
    }

    func receive() -> Data? {
        var buffer = [UInt8](repeating: 0, count: 128)
        let n = recv(fd, &buffer, buffer.count, MSG_DONTWAIT)
        return n < 0 ? nil : Data(buffer.prefix(n))
    }
}

@main @MainActor
private enum ProxyReceiverTests {
    static let keyData = Data(0..<32)
    static let key = SymmetricKey(data: keyData)
    static let sender = Data(repeating: 0x40, count: 16)

    static func signed(_ body: Data) -> Data {
        body + HMAC<SHA256>.authenticationCode(for: body, using: key)
    }

    static func packet(_ kind: String, _ seq: UInt64, _ nonce: Data, _ payload: [UInt8] = []) -> Data {
        var data = Data(("ATP1" + kind).utf8) + sender + nonce
        withUnsafeBytes(of: seq.bigEndian) { data.append(contentsOf: $0) }
        data.append(contentsOf: payload)
        return signed(data)
    }

    static func until(_ description: String, timeout: Double = 1, _ condition: () -> Bool) async throws {
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        while !condition() {
            try check(ProcessInfo.processInfo.systemUptime < deadline, "timeout: \(description)")
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    static func challenge(_ peer: DatagramSocket, _ port: UInt16) async throws -> Data {
        try peer.send(signed(Data("ATP1H".utf8) + sender), to: port)
        var response: Data?
        try await until("challenge") {
            response = peer.receive()
            return response != nil
        }
        guard let response, response.count == 69, response.starts(with: Data("ATP1C".utf8) + sender),
              signed(Data(response.prefix(37))) == response else { throw Failure("invalid challenge") }
        return Data(response[21..<37])
    }

    static func main() async throws {
        let peer = try DatagramSocket()
        let other = try DatagramSocket()
        let port = try DatagramSocket().port
        var statuses: [Bool] = []
        var reports: [[UInt8]] = []
        var times: [TimeInterval] = []
        var resets = 0
        var errors: [String?] = []
        var batteries: [Int?] = []
        let receiver = ProxyReceiver(onReport: { data, time in reports.append(data); times.append(time) },
                                     onConnection: { statuses.append($0) },
                                     onBattery: { batteries.append($0) },
                                     onReset: { resets += 1 }, onError: { errors.append($0) })
        defer { receiver.stop() }
        receiver.start(port: port, key: keyData)
        var tampered = signed(Data("ATP1H".utf8) + sender)
        tampered[tampered.count - 1] ^= 1
        try peer.send(tampered, to: port)
        try peer.send(signed(Data("ATP1H".utf8) + Data(repeating: 0, count: 90)), to: port)
        try await Task.sleep(for: .milliseconds(80))
        try check(peer.receive() == nil, "invalid hello received a challenge")

        let nonce = try await challenge(peer, port)
        try peer.send(packet("B", 200, nonce, [25]), to: port)
        try check(try await challenge(peer, port) == nonce, "challenge changed after battery packet")
        try check(statuses.isEmpty, "unconfirmed connection")
        try peer.send(packet("K", 0, nonce), to: port)
        try await until("valid heartbeat") { statuses == [true] }
        try check(batteries.isEmpty, "battery published before session confirmation")

        var badBattery = packet("B", 100, nonce, [99])
        badBattery[45] = 67
        try peer.send(badBattery, to: port)
        try other.send(packet("B", 100, nonce, [99]), to: port)
        try peer.send(packet("B", 100, nonce, [101]), to: port)
        try peer.send(packet("B", 100, nonce, [6, 7]), to: port)
        try peer.send(packet("B", 8, nonce, [0]), to: port)
        try peer.send(packet("B", 8, nonce, [36]), to: port)
        try peer.send(packet("B", 7, nonce, [35]), to: port)
        try peer.send(packet("B", 10, nonce, [100]), to: port)
        try peer.send(packet("B", 11, nonce, [255]), to: port)
        try await until("ordered authenticated battery readings") { batteries == [0, 100, nil] }
        var touch = [UInt8](repeating: 0, count: 20)
        touch[0] = 2
        touch[18] = 1
        let frame = packet("R", 1, nonce, touch)
        var foreignTouch = touch
        foreignTouch[1] = 123
        try other.send(packet("R", 1, nonce, foreignTouch), to: port)
        try peer.send(frame, to: port)
        try peer.send(frame, to: port)
        try await until("first frame") { reports.count == 1 }
        try check(try await challenge(peer, port) == nonce, "live hello replaced nonce")
        try other.send(signed(Data("ATP1H".utf8) + sender), to: port)
        var invalid = touch
        invalid[18] = 5
        try peer.send(packet("R", 20, nonce, invalid), to: port)
        try peer.send(packet("R", 3, nonce, touch), to: port)
        try peer.send(packet("R", 2, nonce, touch), to: port)
        let neutral = [UInt8](repeating: 0, count: 20)
        try peer.send(packet("R", 4, nonce, neutral), to: port)
        try peer.send(packet("R", 5, nonce, touch), to: port)
        try await until("gap and clean touch") { reports.count == 2 && resets == 1 }
        try check(reports == [touch, touch] && times[1] >= times[0], "unexpected report or timestamp")
        try check(other.receive() == nil, "second endpoint took over a live session")

        // Only fresh input or a keepalive can extend the lifetime of this nonce.
        try await Task.sleep(for: .seconds(1.2))
        try check(try await challenge(peer, port) == nonce, "session expired early")
        try peer.send(packet("R", 5, nonce, touch), to: port)
        try peer.send(packet("B", 12, nonce, [46]), to: port)
        try await until("battery update during idle input") { batteries.last == 46 }
        try await until("timeout from last fresh sequence", timeout: 1.3) { statuses == [true, false] }
        try check(resets == 2, "disconnect did not release held input")
        let fresh = try await challenge(peer, port)
        try check(fresh != nonce, "expired hello replayed old challenge")
        try peer.send(packet("R", 16, nonce, touch), to: port)
        try peer.send(packet("R", 0, fresh, touch), to: port)
        try await until("fresh sender session") { statuses == [true, false, true] && reports.count == 3 }
        try peer.send(packet("B", 100, nonce, [99]), to: port)
        try peer.send(packet("B", 1, fresh, [32]), to: port)
        try await until("battery sequence belongs to new session") { batteries == [0, 100, nil, 46, 32] }
        receiver.stop()
        receiver.start(port: port, key: keyData)
        try await Task.sleep(for: .milliseconds(100))
        try check(try await challenge(peer, port) != fresh, "stop/start reused challenge")
        try check(errors.isEmpty, "binding the same port on restart failed")

        var blocker: DatagramSocket? = try DatagramSocket()
        let occupied = blocker!.port
        receiver.start(port: occupied, key: keyData)
        try await until("bind error") { errors.contains { $0 != nil } }
        blocker = nil
        try await until("bind retry", timeout: 3) { errors.count >= 2 && errors.last! == nil }
        _ = try await challenge(peer, occupied)
        print("ProxyReceiver loopback tests passed")
    }
}
