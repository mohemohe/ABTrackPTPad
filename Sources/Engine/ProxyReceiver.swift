import CryptoKit
import Darwin
import Foundation

/// Receives authenticated digitizer reports and battery readings from the Bluetooth proxy.
@MainActor
final class ProxyReceiver {
    private static let magic = Data("ATP1".utf8)
    private static let timeout: TimeInterval = 2

    private final class Session {
        let address: in_addr_t
        let port: in_port_t
        let sender: Data
        let nonce = SymmetricKey(size: .bits128).withUnsafeBytes { Data($0) }
        var lastActivity: TimeInterval
        var sequence: UInt64?
        var batterySequence: UInt64?
        var awaitRelease = false

        init(_ peer: sockaddr_in, sender: Data, time: TimeInterval) {
            address = peer.sin_addr.s_addr
            port = peer.sin_port
            self.sender = sender
            lastActivity = time
        }

        func matches(_ peer: sockaddr_in, _ id: Data) -> Bool {
            address == peer.sin_addr.s_addr && port == peer.sin_port && sender == id
        }
    }

    private let onReport: ([UInt8], TimeInterval) -> Void
    private let onConnection: (Bool) -> Void
    private let onBattery: (Int?) -> Void
    private let onReset: () -> Void
    private let onError: (String?) -> Void
    private var configuration: (port: UInt16, key: SymmetricKey)?
    private var reader: DispatchSourceRead?
    private var timer: DispatchSourceTimer?
    private var session: Session?
    private var retryAt: TimeInterval = 0
    private var lastError: String?

    init(onReport: @escaping ([UInt8], TimeInterval) -> Void,
         onConnection: @escaping (Bool) -> Void,
         onBattery: @escaping (Int?) -> Void,
         onReset: @escaping () -> Void,
         onError: @escaping (String?) -> Void) {
        self.onReport = onReport
        self.onConnection = onConnection
        self.onBattery = onBattery
        self.onReset = onReset
        self.onError = onError
    }

    deinit {
        reader?.cancel()
        timer?.cancel()
    }

    func start(port: UInt16, key: Data) {
        stop()
        guard port != 0, key.count == 32 else {
            setError("UDP proxy requires a nonzero port and a 32-byte key.")
            return
        }
        configuration = (port, SymmetricKey(data: key))
        retryAt = 0
        let watchdog = DispatchSource.makeTimerSource(queue: .main)
        watchdog.schedule(deadline: .now() + .milliseconds(200), repeating: .milliseconds(200))
        watchdog.setEventHandler { [weak self] in
            guard let self else { return }
            self.expireSession(at: self.now)
            self.openIfNeeded()
        }
        timer = watchdog
        watchdog.resume()
        openIfNeeded()
    }

    func stop() {
        configuration = nil
        timer?.cancel()
        timer = nil
        reader?.cancel()
        discardSession()
        setError(nil)
    }

    private var now: TimeInterval {
        TimeInterval(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1_000_000_000
    }

    private func setError(_ message: String?) {
        guard message != lastError else { return }
        lastError = message
        onError(message)
    }

    private func discardSession() {
        let wasConnected = session?.sequence != nil
        session = nil
        if wasConnected {
            onReset()
            onConnection(false)
        }
    }

    private func expireSession(at time: TimeInterval) {
        if let session, time - session.lastActivity >= Self.timeout { discardSession() }
    }

    private func socketError(_ operation: String, _ code: Int32) {
        setError("UDP \(operation): \(String(cString: strerror(code)))")
    }

    private func openIfNeeded() {
        guard reader == nil, let configuration, now >= retryAt else { return }
        retryAt = now + Self.timeout
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { socketError("socket", errno); return }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = configuration.port.bigEndian
        let flags = fcntl(fd, F_GETFL)
        guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0,
              fcntl(fd, F_SETFD, FD_CLOEXEC) == 0,
              withAddress(&address, { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }) == 0
        else {
            let code = errno
            Darwin.close(fd)
            socketError("listen", code)
            return
        }
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .main)
        source.setEventHandler { [weak self] in self?.drain(fd: fd) }
        // Dispatch owns this fd until cancellation completes. Defer any pending rebind
        // until after close, including when start() immediately follows stop().
        source.setCancelHandler { [weak self] in
            Darwin.close(fd)
            self?.reader = nil
            self?.openIfNeeded()
        }
        reader = source
        source.resume()
        setError(nil)
    }

    private func withAddress<T>(_ address: inout sockaddr_in, _ body: (UnsafeMutablePointer<sockaddr>) -> T) -> T {
        withUnsafeMutablePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1, body) }
    }

    private func drain(fd: Int32) {
        // The longest valid packet is a 97-byte R. An oversized datagram still
        // receives a distinct length even when recvfrom truncates its contents.
        var buffer = [UInt8](repeating: 0, count: 98)
        for _ in 0..<32 {
            guard let reader, !reader.isCancelled, let configuration else { return }
            var peer = sockaddr_in()
            var peerLength = socklen_t(MemoryLayout<sockaddr_in>.size)
            let count = withAddress(&peer) { recvfrom(fd, &buffer, buffer.count, 0, $0, &peerLength) }
            if count < 0 {
                let code = errno
                if code == EINTR { continue }
                if code == EAGAIN || code == EWOULDBLOCK { return }
                retryAt = now + Self.timeout
                reader.cancel()
                discardSession()
                socketError("receive", code)
                return
            }
            guard peer.sin_family == AF_INET, count == 53 || count == 77 || count == 78 || count == 97 else { continue }
            let packet = Data(buffer.prefix(count))
            let body = packet.dropLast(32)
            guard body.starts(with: Self.magic),
                  HMAC<SHA256>.isValidAuthenticationCode(packet.suffix(32), authenticating: body, using: configuration.key)
            else { continue }
            let time = now
            expireSession(at: time)
            let sender = body.subdata(in: 5..<21)
            switch (body[4], count) {
            case (0x48, 53): // H
                challenge(fd: fd, peer: &peer, sender: sender, key: configuration.key, time: time)
            case (0x4b, 77), (0x52, 97), (0x42, 78): // K, R, B
                guard let session, session.matches(peer, sender), body[21..<37] == session.nonce else { continue }
                let sequence = body[37..<45].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
                if count == 78 {
                    acceptBattery(body[45], sequence: sequence, from: session)
                    continue
                }
                let report = count == 97 ? Array(body[45..<65]) : nil
                if let report, report[18] > 4 { continue }
                accept(session, sequence: sequence, report: report, time: time)
            default:
                continue
            }
        }
    }

    private func acceptBattery(_ value: UInt8, sequence: UInt64, from peer: Session) {
        // Battery updates have their own sequence. Only input and keepalives establish
        // a connection, advance its watchdog, or reset a gesture after a lost packet.
        guard peer.sequence != nil, value <= 100 || value == 255 else { return }
        if let previous = peer.batterySequence, sequence <= previous { return }
        peer.batterySequence = sequence
        onBattery(value == 255 ? nil : Int(value))
    }

    private func challenge(fd: Int32, peer: inout sockaddr_in, sender: Data, key: SymmetricKey, time: TimeInterval) {
        if session?.matches(peer, sender) != true {
            guard session?.sequence == nil else { return }
            session = Session(peer, sender: sender, time: time)
        }
        guard let session else { return }
        var response = Self.magic
        response.append(0x43) // C
        response.append(sender)
        response.append(session.nonce)
        response.append(contentsOf: HMAC<SHA256>.authenticationCode(for: response, using: key))
        let sent = response.withUnsafeBytes { bytes in
            withAddress(&peer) { sendto(fd, bytes.baseAddress, bytes.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        if sent < 0 {
            let code = errno
            if code != EAGAIN && code != EINTR { socketError("send", code) }
        } else {
            setError(nil)
        }
    }

    private func accept(_ peer: Session, sequence: UInt64, report: [UInt8]?, time: TimeInterval) {
        let previous = peer.sequence
        if let previous, sequence <= previous { return }
        peer.sequence = sequence
        peer.lastActivity = time
        if let previous, sequence - previous > 1 {
            peer.awaitRelease = true
            onReset()
        } else if previous == nil {
            onConnection(true)
        }
        guard session === peer, let report else { return }
        if peer.awaitRelease {
            // After packet loss a held finger or button may have crossed a
            // gesture boundary. Begin interpretation with the next clean touch.
            let count = Int(report[18])
            let touching = (0..<count).contains { report[$0 * 4] & 2 != 0 }
            if !touching && report[19] & 1 == 0 { peer.awaitRelease = false }
            return
        }
        onReport(report, time)
    }
}
