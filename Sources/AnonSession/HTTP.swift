import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Default hosted AnonSession API base URL (`https://api.anonsession.com`).
public let defaultAnonSessionBaseURL = "https://api.anonsession.com"

/// Outgoing HTTP request passed to ``AnonSessionHTTPTransport``.
public struct AnonSessionHTTPRequest: Sendable, Equatable {
    /// HTTP method (for example, `"GET"`, `"POST"`, `"PATCH"`).
    public var method: String
    /// Full request URL.
    public var url: URL
    /// Outgoing HTTP headers.
    public var headers: [String: String]
    /// Optional raw HTTP request body bytes.
    public var body: Data?
    /// Indicates whether cookie transport semantics are requested for this call.
    public var includeCookies: Bool

    /// Creates an `AnonSessionHTTPRequest`.
    public init(
        method: String,
        url: URL,
        headers: [String: String] = [:],
        body: Data? = nil,
        includeCookies: Bool = false
    ) {
        self.method = method
        self.url = url
        self.headers = headers
        self.body = body
        self.includeCookies = includeCookies
    }

    /// Returns the first header value matching `name` case-insensitively, or `nil` when absent.
    public func headerValue(_ name: String) -> String? {
        AnonSessionHTTPHeaders.value(for: name, in: headers)
    }
}

/// Incoming HTTP response returned by ``AnonSessionHTTPTransport``.
public struct AnonSessionHTTPResponse: Sendable, Equatable {
    /// HTTP status code (for example, `200`, `401`, `403`, `429`).
    public var statusCode: Int
    /// HTTP response headers.
    public var headers: [String: String]
    /// Individual `Set-Cookie` header values returned by the server.
    public var setCookieHeaders: [String]
    /// Raw response body bytes.
    public var body: Data

    /// Creates an `AnonSessionHTTPResponse`.
    public init(
        statusCode: Int,
        headers: [String: String] = [:],
        setCookieHeaders: [String] = [],
        body: Data = Data()
    ) {
        self.statusCode = statusCode
        self.headers = headers
        if setCookieHeaders.isEmpty,
           let setCookie = AnonSessionHTTPHeaders.value(for: "Set-Cookie", in: headers),
           !setCookie.isEmpty {
            self.setCookieHeaders = [setCookie]
        } else {
            self.setCookieHeaders = setCookieHeaders
        }
        self.body = body
    }

    /// Returns the first response header value matching `name` case-insensitively, or `nil` when absent.
    public func headerValue(_ name: String) -> String? {
        if name.caseInsensitiveCompare("Set-Cookie") == .orderedSame {
            if let first = setCookieHeaders.first {
                return first
            }
        }
        return AnonSessionHTTPHeaders.value(for: name, in: headers)
    }

    /// Parsed `as_refresh` cookie update from `setCookieHeaders` (ignoring all other cookies).
    public var refreshCookieUpdate: RefreshCookieUpdate {
        AnonSessionHTTPHeaders.parseRefreshCookieUpdate(from: setCookieHeaders)
    }

    /// Parsed non-empty `as_refresh` cookie value from `setCookieHeaders`, or `nil` when absent or cleared.
    public var refreshCookie: String? {
        if case let .set(value) = refreshCookieUpdate {
            return value
        }
        return nil
    }
}

/// Result of parsing `Set-Cookie` headers strictly for the `as_refresh` cookie.
public enum RefreshCookieUpdate: Sendable, Equatable {
    /// No `as_refresh` `Set-Cookie` header was present in the response.
    case unchanged
    /// Server set `as_refresh` to a non-empty cookie value.
    case set(String)
    /// Server cleared or expired `as_refresh` (empty value, `Max-Age <= 0`, or epoch `Expires`).
    case cleared
}

/// Injectable, strictly `Sendable` HTTP transport abstraction used by ``AnonSessionClient``,
/// ``AnonSessionServer``, and ``JwksVerifier``.
public protocol AnonSessionHTTPTransport: Sendable {
    /// Sends an HTTP request and returns the raw HTTP response.
    ///
    /// - Parameter request: Outgoing HTTP request.
    /// - Returns: Received HTTP response.
    /// - Throws: Network or transport errors (which are normalized to ``AnonSessionError`` by the SDK).
    func send(_ request: AnonSessionHTTPRequest) async throws -> AnonSessionHTTPResponse
}

/// Default `URLSession`-backed ``AnonSessionHTTPTransport`` with strict cookie isolation and finite timeouts.
///
/// Always configures an ephemeral `URLSessionConfiguration` with `httpShouldSetCookies = false`,
/// `httpCookieStorage = nil`, and `httpCookieAcceptPolicy = .never` so shared process cookie storage
/// is never read or polluted across requests. Cookie-mode clients persist `as_refresh` in isolated
/// per-client actor state on ``AnonSessionClient`` only after generation checks pass.
public final class URLSessionHTTPTransport: AnonSessionHTTPTransport, Sendable {
    /// Default per-request network timeout in seconds (`30`).
    public static let defaultRequestTimeout: TimeInterval = 30
    /// Default overall resource timeout in seconds (`60`).
    public static let defaultResourceTimeout: TimeInterval = 60

    private let session: URLSession

    /// Builds an isolated `URLSessionConfiguration.ephemeral` with strict cookie isolation and finite timeouts.
    ///
    /// - Parameters:
    ///   - timeoutIntervalForRequest: Per-request timeout in seconds (default: `30`).
    ///   - timeoutIntervalForResource: Overall resource timeout in seconds (default: `60`).
    /// - Returns: Configured `URLSessionConfiguration`.
    public static func makeIsolatedConfiguration(
        timeoutIntervalForRequest: TimeInterval = defaultRequestTimeout,
        timeoutIntervalForResource: TimeInterval = defaultResourceTimeout
    ) -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieStorage = nil
        config.httpCookieAcceptPolicy = .never
        config.timeoutIntervalForRequest = timeoutIntervalForRequest
        config.timeoutIntervalForResource = timeoutIntervalForResource
        return config
    }

    /// Creates a `URLSessionHTTPTransport` with strict cookie isolation and finite timeouts.
    ///
    /// - Parameters:
    ///   - timeoutIntervalForRequest: Per-request timeout in seconds (default: `30`).
    ///   - timeoutIntervalForResource: Overall resource timeout in seconds (default: `60`).
    public init(
        timeoutIntervalForRequest: TimeInterval = defaultRequestTimeout,
        timeoutIntervalForResource: TimeInterval = defaultResourceTimeout
    ) {
        let config = Self.makeIsolatedConfiguration(
            timeoutIntervalForRequest: timeoutIntervalForRequest,
            timeoutIntervalForResource: timeoutIntervalForResource
        )
        self.session = URLSession(configuration: config)
    }

    /// Sends an HTTP request using the isolated ephemeral `URLSession`.
    ///
    /// - Parameter request: Outgoing HTTP request.
    /// - Returns: Received ``AnonSessionHTTPResponse``.
    /// - Throws: ``AnonSessionError`` with status `503` (`"network_error"`) on transport failure or `499` (`"canceled"`) on cancellation.
    public func send(_ request: AnonSessionHTTPRequest) async throws -> AnonSessionHTTPResponse {
        var urlRequest = URLRequest(url: request.url)
        urlRequest.httpMethod = request.method
        urlRequest.httpBody = request.body
        urlRequest.httpShouldHandleCookies = false
        for (name, value) in request.headers {
            urlRequest.setValue(value, forHTTPHeaderField: name)
        }

        let box = DataTaskBox()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let task = self.session.dataTask(with: urlRequest) { data, response, error in
                    if let error = error {
                        let nsError = error as NSError
                        if nsError.domain == NSURLErrorDomain && nsError.code == NSURLErrorCancelled {
                            continuation.resume(
                                throwing: AnonSessionError(
                                    status: 499,
                                    code: "canceled",
                                    message: "AnonSession HTTP request canceled"
                                )
                            )
                        } else {
                            continuation.resume(
                                throwing: AnonSessionError(
                                    status: 503,
                                    code: "network_error",
                                    message: "AnonSession HTTP request failed: \(error.localizedDescription)"
                                )
                            )
                        }
                        return
                    }

                    guard let httpResponse = response as? HTTPURLResponse else {
                        continuation.resume(
                            throwing: AnonSessionError(
                                status: 502,
                                code: "invalid_response",
                                message: "Expected HTTPURLResponse from AnonSession endpoint"
                            )
                        )
                        return
                    }

                    var headers: [String: String] = [:]
                    var setCookieHeaders: [String] = []
                    for (rawKey, rawValue) in httpResponse.allHeaderFields {
                        let key = String(describing: rawKey)
                        let value = String(describing: rawValue)
                        headers[key] = value
                        if key.caseInsensitiveCompare("Set-Cookie") == .orderedSame {
                            setCookieHeaders.append(contentsOf: Self.splitSetCookieHeader(value))
                        }
                    }

                    continuation.resume(
                        returning: AnonSessionHTTPResponse(
                            statusCode: httpResponse.statusCode,
                            headers: headers,
                            setCookieHeaders: setCookieHeaders,
                            body: data ?? Data()
                        )
                    )
                }
                box.setTask(task)
                task.resume()
            }
        } onCancel: {
            box.cancel()
        }
    }

    internal static func splitSetCookieHeader(_ combined: String) -> [String] {
        // Foundation merges multiple Set-Cookie headers with ", ". Split carefully without breaking Expires=Mon, 01 Jan ...
        var parts: [String] = []
        var current = ""
        let tokens = combined.split(separator: ",", omittingEmptySubsequences: false)
        for (index, rawToken) in tokens.enumerated() {
            let token = String(rawToken)
            if index == 0 {
                current = token
                continue
            }
            let trimmed = token.trimmingCharacters(in: .whitespaces)
            // A new cookie starts with `<name>=...` where the token before `=` has no spaces and is not an Expires weekday.
            if let eqIndex = trimmed.firstIndex(of: "=") {
                let beforeEq = trimmed[..<eqIndex]
                if !beforeEq.isEmpty && !beforeEq.contains(" ") && !beforeEq.contains(";") {
                    parts.append(current.trimmingCharacters(in: .whitespaces))
                    current = trimmed
                    continue
                }
            }
            current += "," + token
        }
        if !current.isEmpty {
            parts.append(current.trimmingCharacters(in: .whitespaces))
        }
        return parts
    }
}

private final class DataTaskBox: @unchecked Sendable {
    private let lock = NSLock()
    private var task: URLSessionDataTask?
    private var cancelled = false

    func setTask(_ task: URLSessionDataTask) {
        lock.lock()
        let shouldCancel = cancelled
        self.task = task
        lock.unlock()
        if shouldCancel {
            task.cancel()
        }
    }

    func cancel() {
        lock.lock()
        cancelled = true
        let active = task
        lock.unlock()
        active?.cancel()
    }
}

/// Case-insensitive HTTP header and cookie extraction utilities.
public enum AnonSessionHTTPHeaders: Sendable {
    /// Returns the header value matching `name` case-insensitively, or `nil` when absent.
    ///
    /// - Parameters:
    ///   - name: Header name to look up.
    ///   - headers: Dictionary of HTTP headers.
    /// - Returns: Header value if present, otherwise `nil`.
    public static func value(for name: String, in headers: [String: String]) -> String? {
        if let exact = headers[name] {
            return exact
        }
        let lower = name.lowercased()
        for (key, value) in headers where key.lowercased() == lower {
            return value
        }
        return nil
    }

    /// Extracts a named cookie value from incoming HTTP request headers.
    ///
    /// - Parameters:
    ///   - headers: Incoming HTTP request headers.
    ///   - name: Cookie name to extract (default: `"as_refresh"`).
    /// - Returns: Extracted cookie value if found, or `nil` when absent.
    public static func extractCookie(
        from headers: [String: String]?,
        name: String = "as_refresh"
    ) -> String? {
        guard let headers = headers,
              let cookieHeader = value(for: "Cookie", in: headers),
              !cookieHeader.isEmpty else {
            return nil
        }
        let prefix = "\(name)="
        for part in cookieHeader.split(separator: ";") {
            let trimmed = part.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix(prefix) {
                return String(trimmed.dropFirst(prefix.count))
            }
        }
        return nil
    }

    /// Extracts a Bearer token from the `Authorization` header of incoming HTTP headers.
    ///
    /// - Parameter headers: Incoming HTTP request headers.
    /// - Returns: Trimmed Bearer token string, or `nil` when missing or not a Bearer scheme.
    public static func extractBearer(from headers: [String: String]?) -> String? {
        guard let headers = headers,
              let raw = value(for: "Authorization", in: headers) else {
            return nil
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count > 7 else { return nil }
        let prefixIndex = trimmed.index(trimmed.startIndex, offsetBy: 6)
        guard trimmed[..<prefixIndex].caseInsensitiveCompare("Bearer") == .orderedSame else {
            return nil
        }
        let afterScheme = trimmed[prefixIndex...]
        guard let first = afterScheme.first, first == " " || first == "\t" else {
            return nil
        }
        let token = afterScheme.trimmingCharacters(in: .whitespacesAndNewlines)
        return token.isEmpty ? nil : token
    }

    /// Parses `Set-Cookie` header values strictly for the `as_refresh` cookie, ignoring all other cookies.
    ///
    /// - Parameter setCookieHeaders: Raw `Set-Cookie` header values returned by the server.
    /// - Returns: ``RefreshCookieUpdate/set(_:)`` when `as_refresh` is set to a non-empty value,
    ///   ``RefreshCookieUpdate/cleared`` when empty or expired (`Max-Age <= 0` or epoch `Expires`),
    ///   or ``RefreshCookieUpdate/unchanged`` when `as_refresh` is absent.
    public static func parseRefreshCookieUpdate(from setCookieHeaders: [String]) -> RefreshCookieUpdate {
        var result: RefreshCookieUpdate = .unchanged
        for header in setCookieHeaders {
            let segments = header.split(separator: ";", omittingEmptySubsequences: false)
            guard let first = segments.first else { continue }
            let pair = first.trimmingCharacters(in: .whitespaces)
            guard let eqIndex = pair.firstIndex(of: "=") else { continue }
            let name = String(pair[..<eqIndex]).trimmingCharacters(in: .whitespaces)
            guard name == "as_refresh" else { continue }
            let value = String(pair[pair.index(after: eqIndex)...]).trimmingCharacters(in: .whitespaces)

            var shouldDelete = value.isEmpty
            for attrRaw in segments.dropFirst() {
                let attr = attrRaw.trimmingCharacters(in: .whitespaces).lowercased()
                if attr.hasPrefix("max-age=") {
                    let rawAge = attr.dropFirst("max-age=".count).trimmingCharacters(in: .whitespaces)
                    if let maxAge = Int(rawAge), maxAge <= 0 {
                        shouldDelete = true
                    }
                } else if attr.hasPrefix("expires=") && attr.contains("1970") {
                    shouldDelete = true
                }
            }

            result = shouldDelete ? .cleared : .set(value)
        }
        return result
    }
}

/// Authenticated HTTP client used internally by ``AnonSessionClient`` and ``AnonSessionServer``.
///
/// Never persists response `Set-Cookie` headers directly; callers inspect
/// ``AnonSessionHTTPResponse/refreshCookieUpdate`` and commit cookie state only after
/// generation and lifecycle checks succeed.
public final class AnonHTTPClient: Sendable {
    /// Normalized API base URL without a trailing slash.
    public let baseURL: String

    private let apiKey: String
    private let transport: any AnonSessionHTTPTransport
    private let includeCookies: Bool

    /// Creates an authenticated `AnonHTTPClient`.
    ///
    /// - Parameters:
    ///   - baseURL: AnonSession API base URL (default: ``defaultAnonSessionBaseURL``).
    ///   - apiKey: Publishable (`pk_...`) or secret (`sk_...`) API key.
    ///   - transport: Injectable HTTP transport (defaults to an isolated ``URLSessionHTTPTransport``).
    ///   - persistCookies: When `true`, marks outgoing requests with `includeCookies = true` for cookie transport mode;
    ///     response `Set-Cookie` headers are never auto-persisted by `AnonHTTPClient`.
    public init(
        baseURL: String = defaultAnonSessionBaseURL,
        apiKey: String,
        transport: (any AnonSessionHTTPTransport)? = nil,
        persistCookies: Bool = false
    ) {
        let trimmed = baseURL.isEmpty ? defaultAnonSessionBaseURL : baseURL
        self.baseURL = Self.trimTrailingSlashes(trimmed)
        self.apiKey = apiKey
        self.transport = transport ?? URLSessionHTTPTransport()
        self.includeCookies = persistCookies
    }

    /// Underlying HTTP transport.
    public var underlyingTransport: any AnonSessionHTTPTransport {
        transport
    }

    /// No-op retained for API compatibility; cookie state is managed in generation-guarded actor state on ``AnonSessionClient``.
    public func clearCookies() async {}

    /// Sends an authenticated JSON HTTP request and decodes the response body into `T`.
    ///
    /// - Parameters:
    ///   - method: HTTP method (for example, `"GET"`, `"POST"`, `"PATCH"`).
    ///   - path: Path relative to `baseURL` (for example, `"/v1/sessions"`).
    ///   - body: Optional JSON request body object.
    ///   - extraHeaders: Additional HTTP headers merged onto the request.
    ///   - responseType: Expected `Decodable` response type.
    /// - Returns: Tuple of decoded payload and raw ``AnonSessionHTTPResponse``.
    /// - Throws: ``AnonSessionError`` on request serialization, transport, HTTP status, or JSON decoding errors.
    public func request<T: Decodable & Sendable>(
        method: String,
        path: String,
        body: JSONObject? = nil,
        extraHeaders: [String: String] = [:],
        as responseType: T.Type = T.self
    ) async throws -> (data: T, response: AnonSessionHTTPResponse) {
        let response = try await sendRaw(
            method: method,
            path: path,
            body: body,
            extraHeaders: extraHeaders
        )
        do {
            let decoded = try JSONDecoder().decode(T.self, from: response.body)
            return (decoded, response)
        } catch {
            throw AnonSessionError(
                status: 502,
                code: "invalid_response",
                message: "Failed to decode JSON response: \(error.localizedDescription)",
                requestId: Self.extractRequestId(from: response)
            )
        }
    }

    /// Sends an authenticated JSON HTTP request without decoding a JSON response body.
    ///
    /// - Parameters:
    ///   - method: HTTP method.
    ///   - path: Path relative to `baseURL`.
    ///   - body: Optional JSON request body object.
    ///   - extraHeaders: Additional HTTP headers.
    /// - Returns: Raw ``AnonSessionHTTPResponse``.
    /// - Throws: ``AnonSessionError`` on request, transport, or non-2xx HTTP status errors.
    @discardableResult
    public func sendRaw(
        method: String,
        path: String,
        body: JSONObject? = nil,
        extraHeaders: [String: String] = [:]
    ) async throws -> AnonSessionHTTPResponse {
        guard let url = URL(string: "\(baseURL)\(path)") else {
            throw AnonSessionError(
                status: 400,
                code: "invalid_request",
                message: "Invalid request URL: \(baseURL)\(path)"
            )
        }

        var encodedBody: Data?
        if let body = body {
            do {
                let encoder = JSONEncoder()
                encodedBody = try encoder.encode(JSONValue.object(body))
            } catch {
                throw AnonSessionError(
                    status: 400,
                    code: "invalid_request",
                    message: "Failed to encode JSON body: \(error.localizedDescription)"
                )
            }
        }

        var headers = extraHeaders
        headers["Authorization"] = "Bearer \(apiKey)"
        if encodedBody != nil {
            headers["Content-Type"] = "application/json"
        }

        let request = AnonSessionHTTPRequest(
            method: method,
            url: url,
            headers: headers,
            body: encodedBody,
            includeCookies: includeCookies
        )

        let response = try await sendThroughTransport(request)

        guard (200...299).contains(response.statusCode) else {
            let (code, message) = Self.readErrorDetails(body: response.body, status: response.statusCode)
            throw AnonSessionError(
                status: response.statusCode,
                code: code,
                message: message,
                requestId: Self.extractRequestId(from: response),
                retryAfter: Self.extractRetryAfter(from: response)
            )
        }

        return response
    }

    /// Sends an unauthenticated JSON POST request to an external endpoint (such as `mintEndpoint`).
    internal func sendExternalPost<T: Decodable & Sendable>(
        urlString: String,
        body: JSONObject,
        extraHeaders: [String: String] = [:],
        as responseType: T.Type = T.self
    ) async throws -> (data: T, response: AnonSessionHTTPResponse) {
        guard let url = URL(string: urlString) else {
            throw AnonSessionError(
                status: 400,
                code: "invalid_request",
                message: "Invalid mintEndpoint URL: \(urlString)"
            )
        }
        let encodedBody = try JSONEncoder().encode(JSONValue.object(body))
        var headers = extraHeaders
        headers["Content-Type"] = "application/json"

        let request = AnonSessionHTTPRequest(
            method: "POST",
            url: url,
            headers: headers,
            body: encodedBody,
            includeCookies: includeCookies
        )
        let response = try await sendThroughTransport(request)

        guard (200...299).contains(response.statusCode) else {
            let text = String(data: response.body, encoding: .utf8) ?? ""
            throw AnonSessionError(
                status: response.statusCode,
                code: "mint_endpoint_\(response.statusCode)",
                message: text.isEmpty ? "mintEndpoint failed (\(response.statusCode))" : text,
                requestId: Self.extractRequestId(from: response),
                retryAfter: Self.extractRetryAfter(from: response)
            )
        }

        do {
            let decoded = try JSONDecoder().decode(T.self, from: response.body)
            return (decoded, response)
        } catch {
            throw AnonSessionError(
                status: 502,
                code: "invalid_response",
                message: "Invalid mintEndpoint JSON: \(error.localizedDescription)"
            )
        }
    }

    private func sendThroughTransport(_ request: AnonSessionHTTPRequest) async throws -> AnonSessionHTTPResponse {
        do {
            return try await transport.send(request)
        } catch let error as AnonSessionError {
            throw error
        } catch is CancellationError {
            throw AnonSessionError(
                status: 499,
                code: "canceled",
                message: "AnonSession HTTP request canceled"
            )
        } catch {
            throw AnonSessionError(
                status: 503,
                code: "network_error",
                message: "AnonSession HTTP request failed: \(error.localizedDescription)"
            )
        }
    }

    internal static func trimTrailingSlashes(_ value: String) -> String {
        var result = value
        while result.hasSuffix("/") {
            result.removeLast()
        }
        return result
    }

    internal static func readErrorDetails(body: Data, status: Int) -> (code: String, message: String) {
        let fallbackText = String(data: body, encoding: .utf8) ?? ""
        if !body.isEmpty,
           let decoded = try? JSONDecoder().decode(JSONValue.self, from: body),
           case let .object(root) = decoded {
            let nested = root["error"]?.objectValue
            let code = nested?["code"]?.stringValue
                ?? root["code"]?.stringValue
                ?? "http_\(status)"
            let message = nested?["message"]?.stringValue
                ?? root["message"]?.stringValue
                ?? (fallbackText.isEmpty ? "Request failed with status \(status)" : fallbackText)
            return (code, message)
        }
        return (
            "http_\(status)",
            fallbackText.isEmpty ? "Request failed with status \(status)" : fallbackText
        )
    }

    internal static func extractRequestId(from response: AnonSessionHTTPResponse) -> String? {
        response.headerValue("X-Request-Id") ?? response.headerValue("Request-Id")
    }

    internal static func extractRetryAfter(from response: AnonSessionHTTPResponse) -> TimeInterval? {
        guard let raw = response.headerValue("Retry-After")?.trimmingCharacters(in: .whitespaces),
              let seconds = TimeInterval(raw),
              seconds >= 0 else {
            return nil
        }
        return seconds
    }
}
