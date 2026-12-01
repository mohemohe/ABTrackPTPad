// Minimal test runner (no XCTest): compiled together with Sources/Engine by Tests/run.sh.
import Foundation
import CoreGraphics

@MainActor
final class RecordingSink: EventSink {
    enum Call: Equatable {
        case move(dx: Double, dy: Double)
        case button(CGMouseButton, Bool)
        case scroll(dx: Double, dy: Double, phase: Phase, momentum: MomentumPhase)
        case magnify(Double, Phase)
        case rotate(Double, Phase)
        case smartZoom
        case dockSwipe(Double, SwipeMotion, Phase)
    }
    var calls: [Call] = []
    private(set) var leftDown = false
    private(set) var rightDown = false
    func moveCursor(dx: Double, dy: Double) { calls.append(.move(dx: dx, dy: dy)) }
    func button(_ b: CGMouseButton, down: Bool) {
        if b == .left { leftDown = down } else if b == .right { rightDown = down }
        calls.append(.button(b, down))
    }
    func scroll(dx: Double, dy: Double, phase: Phase, momentum: MomentumPhase, natural: Bool) { calls.append(.scroll(dx: dx, dy: dy, phase: phase, momentum: momentum)) }
    func magnify(_ d: Double, phase: Phase) { calls.append(.magnify(d, phase)) }
    func rotate(_ d: Double, phase: Phase) { calls.append(.rotate(d, phase)) }
    func smartZoom() { calls.append(.smartZoom) }
    func dockSwipe(delta: Double, motion: SwipeMotion, phase: Phase) { calls.append(.dockSwipe(delta, motion, phase)) }
}

/// Builds a 20-byte PTP report payload (report ID stripped) for the given contacts.
func makeReport(_ contacts: [(id: Int, x: Int, y: Int)], button: Bool = false) -> [UInt8] {
    var d = [UInt8](repeating: 0, count: 20)
    for (i, c) in contacts.prefix(4).enumerated() {
        d[4 * i] = UInt8(0x03 | (c.id << 2))                    // confidence + tip + id
        d[4 * i + 1] = UInt8(c.x & 0xFF)
        d[4 * i + 2] = UInt8((c.x >> 8) & 0x0F) | UInt8((c.y & 0x0F) << 4)
        d[4 * i + 3] = UInt8(c.y >> 4)
    }
    d[18] = UInt8(contacts.count)
    d[19] = button ? 1 : 0
    return d
}

@MainActor
func freshEngine(configure: (Settings) -> Void = { _ in }) -> (GestureEngine, RecordingSink) {
    let defaults = UserDefaults(suiteName: "io.github.knkz1114.abtrackptpad.tests")!
    defaults.removePersistentDomain(forName: "io.github.knkz1114.abtrackptpad.tests")
    let sink = RecordingSink()
    let settings = Settings(defaults: defaults)
    configure(settings)
    return (GestureEngine(settings: settings, sink: sink), sink)
}

var failures = 0
func check(_ cond: Bool, _ name: String) {
    print((cond ? "PASS " : "FAIL ") + name)
    if !cond { failures += 1 }
}

@MainActor
func gb() -> Double { CFAbsoluteTimeGetCurrent() }

@MainActor
func runTests() {
    do {
        let suite = "io.github.knkz1114.abtrackptpad.tests.proxySmoothing"
        let store = UserDefaults(suiteName: suite)!
        store.removePersistentDomain(forName: suite)
        defer { store.removePersistentDomain(forName: suite) }
        let settings = Settings(defaults: store)
        settings.smoothing = 2.8
        settings.proxyConfiguration.enabled = true
        check(settings.smoothing == 15, "proxy uses the responsive cutoff independently of direct input")
        settings.smoothing = 30
        let restored = Settings(defaults: store)
        check(restored.smoothing == 30, "proxy cutoff survives restart")
        restored.resetAdvanced()
        restored.proxyConfiguration.enabled = false
        check(restored.smoothing == 2.8, "resetting proxy tuning preserves direct input tuning")
        store.removeObject(forKey: "proxySmoothing")
        restored.proxyConfiguration.enabled = true
        check(Settings(defaults: store).smoothing == 2.8, "existing custom proxy cutoff migrates")
    }
    // 1. one finger moving right → cursor moves right
    do {
        let (e, s) = freshEngine()
        var t = 0.0
        for x in stride(from: 500, through: 600, by: 5) { e.handleReport(makeReport([(0, x, 700)]), time: t); t += 0.008 }
        let moves = s.calls.compactMap { if case .move(let dx, _) = $0 { return dx } else { return nil } }
        check(moves.count >= 10 && moves.allSatisfy { $0 > 0 }, "one finger moves cursor right (\(moves.count) moves)")
    }
    // 2. quick touch and release without movement → left click
    do {
        let (e, s) = freshEngine()
        e.handleReport(makeReport([(0, 500, 700)]), time: 0)
        e.handleReport(makeReport([(0, 502, 701)]), time: 0.05)
        e.handleReport(makeReport([]), time: 0.1)
        let buttons = s.calls.filter { if case .button = $0 { return true } else { return false } }
        check(buttons == [.button(.left, true), .button(.left, false)], "tap → left click")
    }
    // 3. two fingers moving down → scroll began, natural direction (positive dy)
    do {
        let (e, s) = freshEngine()
        var t = 0.0
        for y in stride(from: 600, through: 700, by: 5) { e.handleReport(makeReport([(0, 500, y), (1, 700, y)]), time: t); t += 0.008 }
        let began = s.calls.first { if case .scroll(_, _, .began, _) = $0 { return true } else { return false } }
        var dy = 0.0
        if case .scroll(_, let d, _, _)? = began { dy = d }
        check(began != nil && dy > 0, "two fingers → scroll began with natural dy > 0 (\(dy))")
        check(s.calls.first == .scroll(dx: 0, dy: 0, phase: .mayBegin, momentum: .none), "two fingers → mayBegin first")
    }
    // 4. two fingers spreading → pinch
    do {
        let (e, s) = freshEngine()
        var t = 0.0
        for i in 0..<20 { e.handleReport(makeReport([(0, 600 - i * 4, 700), (1, 800 + i * 4, 700)]), time: t); t += 0.008 }
        let mag = s.calls.contains { if case .magnify(_, .began) = $0 { return true } else { return false } }
        check(mag, "two fingers spreading → magnify began")
    }
    // 5. three fingers moving up → vertical dock swipe with positive progress
    do {
        let (e, s) = freshEngine()
        var t = 0.0
        for i in 0..<20 { e.handleReport(makeReport([(0, 500, 800 - i * 5), (1, 700, 800 - i * 5), (2, 900, 800 - i * 5)]), time: t); t += 0.008 }
        e.handleReport(makeReport([]), time: t)
        var began: Double? = nil
        for c in s.calls { if case .dockSwipe(let d, .vertical, .began) = c { began = d } }
        let ended = s.calls.contains { if case .dockSwipe(_, .vertical, .ended) = $0 { return true } else { return false } }
        check((began ?? -1) > 0 && ended, "three fingers up → vertical swipe began (\(began ?? -1)) and ended")
    }
    // 6. unused slots must not delete contact 0 (regression)
    do {
        let (e, s) = freshEngine()
        var t = 0.0
        for x in stride(from: 500, through: 560, by: 5) { e.handleReport(makeReport([(0, x, 700)]), time: t); t += 0.008 }
        check(s.calls.contains { if case .move = $0 { return true } else { return false } }, "contact id 0 survives empty slots")
    }
    // 7a. two fingers rotating → rotate began
    do {
        let (e, s) = freshEngine()
        var t = gb()
        for i in 0..<25 {
            let a = Double(i) * 0.03
            let cx = 700.0, cy = 700.0, r = 300.0
            let x0 = Int(cx + r * cos(a)), y0 = Int(cy + r * sin(a))
            let x1 = Int(cx - r * cos(a)), y1 = Int(cy - r * sin(a))
            e.handleReport(makeReport([(0, x0, y0), (1, x1, y1)]), time: t); t += 0.008
        }
        let rot = s.calls.contains { if case .rotate(_, .began) = $0 { return true } else { return false } }
        check(rot, "two fingers rotating → rotate began")
    }
    // 7b. two two-finger taps → smart zoom
    do {
        let (e, s) = freshEngine()
        var t = gb()
        e.handleReport(makeReport([(0, 600, 700), (1, 800, 700)]), time: t)
        e.handleReport(makeReport([]), time: t + 0.08)
        t += 0.2
        e.handleReport(makeReport([(0, 600, 700), (1, 800, 700)]), time: t)
        e.handleReport(makeReport([]), time: t + 0.08)
        let zoom = s.calls.contains { if case .smartZoom = $0 { return true } else { return false } }
        check(zoom, "two-finger double tap → smart zoom")
    }
    // 7. tap-to-click disabled → no click
    do {
        let (e, s) = freshEngine()
        // settings from fresh defaults: tapToClick on. Toggle off via a second Settings instance sharing the suite.
        let defaults = UserDefaults(suiteName: "io.github.knkz1114.abtrackptpad.tests")!
        let settings = Settings(defaults: defaults); settings.tapToClick = false
        let sink = RecordingSink()
        let e2 = GestureEngine(settings: settings, sink: sink)
        e2.handleReport(makeReport([(0, 500, 700)]), time: 0)
        e2.handleReport(makeReport([]), time: 0.1)
        check(sink.calls.isEmpty, "tapToClick off → no click")
        _ = e; _ = s
    }
}

@MainActor
func runPointerHoldTests() {
    let pair = [(0, 500, 700), (1, 800, 700)]
    var secondUp = makeReport(pair)
    secondUp[4] &= ~0x02
    var bothUp = secondUp
    bothUp[0] &= ~0x02

    for liftTogether in [false, true] {
        let (e, s) = freshEngine()
        e.handleReport(makeReport(pair), time: 1)
        if !liftTogether {
            e.handleReport(secondUp, time: 1.008)
            s.calls.removeAll()
            e.handleReport(makeReport([(0, 550, 700)]), time: 1.016)
            check(s.calls.isEmpty, "a moving finger left on the pad is held after a two-finger gesture")
        }
        e.handleReport(liftTogether ? bothUp : makeReport([]), time: 1.024)
        e.handleReport(makeReport([(0, 500, 700)]), time: 1.032)
        s.calls.removeAll()
        e.handleReport(makeReport([(0, 550, 700)]), time: 1.040)
        let moved = s.calls.contains { if case .move = $0 { return true }; return false }
        check(moved, liftTogether ? "2 → 0 → 1 moves immediately after both tips lift" :
                                    "2 → 1 → 0 → 1 moves immediately after the remaining tip lifts")
    }
    for liftEdge in [false, true] {
        let (e, s) = freshEngine()
        let withEdge = pair + [(2, 20, 700)]
        e.handleReport(makeReport(withEdge), time: 1)
        var edgeOnly = makeReport(withEdge)
        edgeOnly[0] &= ~0x02
        edgeOnly[4] &= ~0x02
        e.handleReport(edgeOnly, time: 1.008)  // No active fingers, but an edge contact remains.
        if liftEdge { e.handleReport(makeReport([]), time: 1.016) }
        e.handleReport(makeReport([(2, 500, 700)]), time: 1.024)
        s.calls.removeAll()
        e.handleReport(makeReport([(2, 550, 700)]), time: 1.032)
        let moved = s.calls.contains { if case .move = $0 { return true }; return false }
        check(moved == liftEdge, liftEdge ? "lifting the last edge contact clears the hold" :
                                           "an edge contact moving into the finger area keeps the hold")
        if !liftEdge {
            e.handleReport(makeReport([(2, 600, 700)]), time: 1.170)
            check(s.calls.contains { if case .move = $0 { return true }; return false },
                  "pointer movement resumes after the hold expires")
        }
    }
}

@MainActor
func runCancellationTests() {
    do {
        let (e, s) = freshEngine()
        e.handleReport(makeReport([(0, 500, 700)]), time: 1)
        e.cancelInput()
        e.cancelInput()
        check(s.calls.isEmpty, "interrupting a tap produces no click")
        // The missing lift for contact 0 must not turn contact 1 into a two-finger gesture.
        e.handleReport(makeReport([(1, 800, 700)]), time: 2)
        e.handleReport(makeReport([(1, 850, 700)]), time: 2.008)
        check(s.calls.count == 1 && s.calls.contains { if case .move = $0 { return true } else { return false } },
              "new stream moves the pointer using only its own contacts")
    }
    do {
        let (e, s) = freshEngine()
        e.handleReport(makeReport([(0, 500, 700)]), time: 1)
        e.handleReport(makeReport([]), time: 1.05)
        e.cancelInput()
        s.calls.removeAll()
        e.handleReport(makeReport([(0, 500, 700)]), time: 1.10)
        check(s.calls.isEmpty, "a previous stream's tap cannot start a tap-drag")

        let two = makeReport([(0, 500, 700), (1, 800, 700)])
        e.cancelInput()
        e.handleReport(two, time: 2)
        e.handleReport(makeReport([]), time: 2.05)
        e.cancelInput()
        e.handleReport(two, time: 2.10)
        e.handleReport(makeReport([]), time: 2.15)
        check(!s.calls.contains(.smartZoom), "two-finger taps across a disconnect cannot trigger smart zoom")
    }
    do {
        let (e, s) = freshEngine()
        let two = [(0, 500, 700), (1, 800, 700)]
        e.handleReport(makeReport(two, button: true), time: 1)
        s.calls.removeAll()
        e.cancelInput()
        e.cancelInput()
        e.handleReport(makeReport([]), time: 2)
        check(s.calls == [.scroll(dx: 0, dy: 0, phase: .cancelled, momentum: .none), .button(.right, false)],
              "disconnect releases a physical right click and cancels the pending scroll exactly once")
        e.handleReport(makeReport([(0, 500, 700)], button: true), time: 2.1)
        e.cancelInput()
        check(s.calls.suffix(2) == [.button(.left, true), .button(.left, false)],
              "a fresh physical left click is recognized and released on disconnect")
    }
    do {
        var settings: Settings!
        let (e, s) = freshEngine {
            settings = $0
            $0.threeFingerDrag = true
            $0.dragLockTimeout = 0
        }
        let three = makeReport([(0, 500, 700), (1, 800, 700), (2, 1100, 700)])
        e.handleReport(three, time: 1)
        e.handleReport(makeReport([]), time: 1.1)
        e.cancelInput()
        check(s.calls == [.button(.left, true), .button(.left, false)], "disconnect releases a locked drag")

        settings.dragLockTimeout = 60
        e.handleReport(three, time: 2)
        e.handleReport(makeReport([]), time: 2.1)
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.02))
        check(s.leftDown, "old drag-lock deadline cannot release a later drag")
        e.cancelInput()
    }
    for fingersLifted in [false, true] {
        let (e, s) = freshEngine()
        var t = 1.0
        for y in stride(from: 600, through: 700, by: 5) {
            e.handleReport(makeReport([(0, 500, y), (1, 700, y)]), time: t)
            t += 0.008
        }
        if fingersLifted {
            e.handleReport(makeReport([]), time: t)
            check(s.calls.last == .scroll(dx: 0, dy: 0, phase: .none, momentum: .begin), "fixture starts momentum")
        }
        s.calls.removeAll()
        e.cancelInput()
        e.cancelInput()
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.025))
        if fingersLifted {
            check(s.calls == [.scroll(dx: 0, dy: 0, phase: .none, momentum: .end)],
                  "disconnect stops running momentum and its timer")
        } else {
            check(s.calls == [.scroll(dx: 0, dy: 0, phase: .cancelled, momentum: .none)],
                  "an interrupted scroll is cancelled without starting momentum")
        }
    }
}

@main
struct TestMain {
    static func main() {
        MainActor.assumeIsolated { runTests(); runCancellationTests(); runPointerHoldTests() }
        print(failures == 0 ? "ALL PASSED" : "\(failures) FAILED")
        exit(failures == 0 ? 0 : 1)
    }
}
