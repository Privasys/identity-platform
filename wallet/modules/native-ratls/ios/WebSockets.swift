// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import Foundation

/// WebSockets on URLSessionWebSocketTask, for the sign-in relay.
///
/// React Native's own WebSocket on iOS runs on SecureTransport, which has no
/// TLS 1.3, and the platform's fronts accept TLS 1.3 only. URLSession speaks
/// TLS 1.3 (with the hybrid post-quantum key exchange from iOS 26). An
/// ephemeral session with the system's standard certificate checks: no
/// pinning, as before. Only wss:// is opened. Text frames only, which is all the relay
/// sends.
final class WebSockets: NSObject, URLSessionWebSocketDelegate {
    static let shared = WebSockets()

    /// Where events go: ["id": Int, "type": "open" | "message" | "error" | "close", "data": String?].
    var emit: (([String: Any]) -> Void)?

    /// Ephemeral: no cookie jar, cache or credential store keeps anything
    /// (the session token travels in the URL's query). TLS 1.3 at least.
    private lazy var session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.tlsMinimumSupportedProtocolVersion = .TLSv13
        return URLSession(configuration: config, delegate: self, delegateQueue: nil)
    }()
    private let lock = NSLock()
    private var nextId = 0
    private var tasks: [Int: URLSessionWebSocketTask] = [:]
    private var ids: [Int: Int] = [:] // task identifier -> socket id

    private func send(_ id: Int, _ type: String, _ data: String? = nil) {
        var event: [String: Any] = ["id": id, "type": type]
        if let data { event["data"] = data }
        emit?(event)
    }

    private func idFor(_ task: URLSessionTask) -> Int? {
        lock.lock(); defer { lock.unlock() }
        return ids[task.taskIdentifier]
    }

    private func drop(_ id: Int) {
        lock.lock(); defer { lock.unlock() }
        if let task = tasks.removeValue(forKey: id) { ids.removeValue(forKey: task.taskIdentifier) }
    }

    /// Open a socket; its events follow. Returns its id, or -1 for anything but a wss:// URL.
    func open(_ urlString: String) -> Int {
        guard let url = URL(string: urlString), url.scheme == "wss" else { return -1 }
        let task = session.webSocketTask(with: url)
        lock.lock()
        nextId += 1
        let id = nextId
        tasks[id] = task
        ids[task.taskIdentifier] = id
        lock.unlock()
        receive(id, task)
        task.resume()
        return id
    }

    private func receive(_ id: Int, _ task: URLSessionWebSocketTask) {
        task.receive { [weak self] result in
            guard let self else { return }
            switch result {
            case .success(.string(let text)):
                self.send(id, "message", text)
                self.receive(id, task)
            case .success(.data(let data)):
                self.send(id, "message", String(decoding: data, as: UTF8.self))
                self.receive(id, task)
            case .success:
                self.receive(id, task)
            case .failure:
                // The task's completion reports the error or the close.
                break
            }
        }
    }

    func sendText(_ id: Int, _ text: String) {
        lock.lock(); let task = tasks[id]; lock.unlock()
        task?.send(.string(text)) { [weak self] error in
            if error != nil { self?.send(id, "error") }
        }
    }

    func close(_ id: Int) {
        lock.lock(); let task = tasks[id]; lock.unlock()
        task?.cancel(with: .normalClosure, reason: nil)
    }

    // MARK: URLSessionWebSocketDelegate

    func urlSession(_ session: URLSession, webSocketTask: URLSessionWebSocketTask, didOpenWithProtocol protocol: String?) {
        if let id = idFor(webSocketTask) { send(id, "open") }
    }

    func urlSession(_ session: URLSession, webSocketTask: URLSessionWebSocketTask,
                    didCloseWith closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?) {
        if let id = idFor(webSocketTask) {
            drop(id)
            send(id, "close")
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        guard let id = idFor(task) else { return }
        drop(id)
        if error != nil { send(id, "error") }
        send(id, "close")
    }
}
