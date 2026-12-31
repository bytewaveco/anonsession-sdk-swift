import Foundation

/// Structured error thrown by AnonSession HTTP clients, JWKS verification, Proof-of-Work solving, and webhook handlers.
public struct AnonSessionError: Error, Sendable, Equatable, LocalizedError {
    /// HTTP status code associated with the failure (for example, `401`, `403`, `409`, `429`, `501`).
    public let status: Int

    /// Machine-readable AnonSession error code (for example, `"challenge_required"`, `"token_expired"`).
    public let code: String

    /// Human-readable description of the failure.
    public let message: String

    /// Optional upstream request identifier extracted from response headers (`X-Request-Id`), when available.
    public let requestId: String?

    /// Optional server-advised retry delay in seconds extracted from `Retry-After`, when available.
    public let retryAfter: TimeInterval?

    /// Creates a structured `AnonSessionError`.
    ///
    /// - Parameters:
    ///   - status: HTTP status code associated with the failure.
    ///   - code: Machine-readable AnonSession error code.
    ///   - message: Human-readable description of the failure.
    ///   - requestId: Optional upstream request identifier.
    ///   - retryAfter: Optional retry delay in seconds.
    public init(
        status: Int,
        code: String,
        message: String,
        requestId: String? = nil,
        retryAfter: TimeInterval? = nil
    ) {
        self.status = status
        self.code = code
        self.message = message
        self.requestId = requestId
        self.retryAfter = retryAfter
    }

    /// Localized human-readable description suitable for logging and diagnostics.
    public var errorDescription: String? {
        "AnonSessionError(\(status) \(code)): \(message)"
    }
}
