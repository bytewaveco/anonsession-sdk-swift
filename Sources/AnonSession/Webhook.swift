import Crypto
import Foundation

/// Typed event callbacks dispatched by ``AnonSessionWebhook/handleWebhook(headers:rawBody:secret:toleranceSec:nowSec:handlers:)``.
public struct WebhookHandlers: Sendable {
    /// Invoked when a new account adopts a guest principal (`principal.promoted`).
    public let onPromoted: (@Sendable (PrincipalPromotedWebhookEvent) async throws -> Void)?
    /// Invoked when a guest principal merges into an existing account (`principal.merged`).
    public let onMerged: (@Sendable (PrincipalMergedWebhookEvent) async throws -> Void)?
    /// Invoked when unclaimed anonymous principals expire (`principal.expired`).
    public let onExpired: (@Sendable (PrincipalExpiredWebhookEvent) async throws -> Void)?
    /// Catch-all callback invoked for every verified webhook event after any specific handler.
    public let onEvent: (@Sendable (AnonSessionWebhookEvent) async throws -> Void)?

    /// Creates a `WebhookHandlers` configuration.
    public init(
        onPromoted: (@Sendable (PrincipalPromotedWebhookEvent) async throws -> Void)? = nil,
        onMerged: (@Sendable (PrincipalMergedWebhookEvent) async throws -> Void)? = nil,
        onExpired: (@Sendable (PrincipalExpiredWebhookEvent) async throws -> Void)? = nil,
        onEvent: (@Sendable (AnonSessionWebhookEvent) async throws -> Void)? = nil
    ) {
        self.onPromoted = onPromoted
        self.onMerged = onMerged
        self.onExpired = onExpired
        self.onEvent = onEvent
    }
}

/// Webhook signature verification and typed event dispatch utilities for AnonSession webhooks.
public enum AnonSessionWebhook: Sendable {
    /// Default allowed timestamp drift in seconds (`300` / 5 minutes).
    public static let defaultToleranceSeconds: Int64 = 300

    /// Verifies an `X-AnonSession-Signature: t=<unix>,v1=<hex>` header using constant-time HMAC-SHA256.
    ///
    /// - Parameters:
    ///   - secret: Project webhook signing secret (`whsec_...`).
    ///   - header: Raw value of the incoming `X-AnonSession-Signature` HTTP header.
    ///   - rawBody: Exact raw request body bytes received over the wire before JSON parsing.
    ///   - toleranceSec: Maximum allowed timestamp drift in seconds (default: `300`).
    ///   - nowSec: Optional Unix timestamp override in seconds (defaults to current wall-clock time).
    /// - Returns: `true` if the timestamp is within tolerance and the HMAC-SHA256 signature matches.
    public static func verifyWebhookSignature(
        secret: String,
        header: String,
        rawBody: Data,
        toleranceSec: Int64 = defaultToleranceSeconds,
        nowSec: Int64? = nil
    ) -> Bool {
        let now = nowSec ?? Int64(Date().timeIntervalSince1970)

        var timestamp: Int64?
        var sigHex: String?

        for part in header.split(separator: ",") {
            let trimmed = part.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("t=") {
                if let parsed = Int64(trimmed.dropFirst(2)) {
                    timestamp = parsed
                }
            } else if trimmed.hasPrefix("v1=") {
                sigHex = String(trimmed.dropFirst(3))
            }
        }

        guard let ts = timestamp, let receivedHex = sigHex, !receivedHex.isEmpty else {
            return false
        }
        guard AnonSessionPolicy.isWebhookTimestampValid(
            timestamp: ts,
            nowSec: now,
            toleranceSec: toleranceSec
        ) else {
            return false
        }

        var message = Data("\(ts).".utf8)
        message.append(rawBody)

        let key = SymmetricKey(data: Data(secret.utf8))
        let mac = HMAC<SHA256>.authenticationCode(for: message, using: key)
        let expectedHex = hexString(mac)

        return timingSafeEqual(Data(expectedHex.utf8), Data(receivedHex.lowercased().utf8))
    }

    /// Verifies an `X-AnonSession-Signature` header against a UTF-8 raw body string.
    ///
    /// - Parameters:
    ///   - secret: Project webhook signing secret (`whsec_...`).
    ///   - header: Raw value of the incoming `X-AnonSession-Signature` header.
    ///   - rawBody: Exact raw request body string received over the wire.
    ///   - toleranceSec: Maximum allowed timestamp drift in seconds (default: `300`).
    ///   - nowSec: Optional Unix timestamp override in seconds.
    /// - Returns: `true` if signature and replay-window checks pass.
    public static func verifyWebhookSignature(
        secret: String,
        header: String,
        rawBody: String,
        toleranceSec: Int64 = defaultToleranceSeconds,
        nowSec: Int64? = nil
    ) -> Bool {
        verifyWebhookSignature(
            secret: secret,
            header: header,
            rawBody: Data(rawBody.utf8),
            toleranceSec: toleranceSec,
            nowSec: nowSec
        )
    }

    /// Verifies an incoming webhook request's signature, headers, and JSON body and returns the typed ``AnonSessionWebhookEvent``.
    ///
    /// - Parameters:
    ///   - headers: Incoming HTTP request headers (`X-AnonSession-Signature`, `X-AnonSession-Event`, `X-AnonSession-Delivery`).
    ///   - rawBody: Exact raw request body bytes received over the wire.
    ///   - secret: Project webhook signing secret (`whsec_...`).
    ///   - toleranceSec: Maximum allowed timestamp drift in seconds (default: `300`).
    ///   - nowSec: Optional Unix timestamp override in seconds.
    /// - Returns: Verified and parsed ``AnonSessionWebhookEvent``.
    /// - Throws: ``AnonSessionError`` with status `401` on invalid signature or `400` on malformed/unknown payload.
    public static func verifyWebhookRequest(
        headers: [String: String],
        rawBody: Data,
        secret: String,
        toleranceSec: Int64 = defaultToleranceSeconds,
        nowSec: Int64? = nil
    ) throws -> AnonSessionWebhookEvent {
        let signature = AnonSessionHTTPHeaders.value(for: "X-AnonSession-Signature", in: headers) ?? ""
        let eventType = AnonSessionHTTPHeaders.value(for: "X-AnonSession-Event", in: headers) ?? ""
        let deliveryId = AnonSessionHTTPHeaders.value(for: "X-AnonSession-Delivery", in: headers)

        guard verifyWebhookSignature(
            secret: secret,
            header: signature,
            rawBody: rawBody,
            toleranceSec: toleranceSec,
            nowSec: nowSec
        ) else {
            throw AnonSessionError(
                status: 401,
                code: "invalid_webhook_signature",
                message: "X-AnonSession-Signature verification failed"
            )
        }

        let parsedValue: JSONValue
        do {
            parsedValue = try JSONDecoder().decode(JSONValue.self, from: rawBody)
        } catch {
            throw AnonSessionError(
                status: 400,
                code: "invalid_webhook_payload",
                message: "Webhook body is not valid JSON"
            )
        }

        guard case let .object(parsed) = parsedValue else {
            throw AnonSessionError(
                status: 400,
                code: "invalid_webhook_payload",
                message: "Webhook body must be a JSON object"
            )
        }

        switch eventType {
        case WebhookEventType.expired.rawValue:
            let principalIds = (parsed["principal_ids"]?.arrayValue ?? [])
                .compactMap { $0.stringValue }
            return .expired(
                PrincipalExpiredWebhookEvent(
                    deliveryId: deliveryId,
                    principalIds: principalIds
                )
            )

        case WebhookEventType.promoted.rawValue, WebhookEventType.merged.rawValue:
            guard let principalId = parsed["principal_id"]?.stringValue, !principalId.isEmpty,
                  let provider = parsed["provider"]?.stringValue, !provider.isEmpty,
                  let providerUserId = parsed["provider_user_id"]?.stringValue, !providerUserId.isEmpty else {
                throw AnonSessionError(
                    status: 400,
                    code: "invalid_webhook_payload",
                    message: "Malformed \(eventType) webhook payload"
                )
            }

            let contextJson = parsed["context_json"]?.stringValue ?? "{}"
            let mergedFromRaw = parsed["merged_from_principal_id"]?.stringValue
            let mergedFrom = (mergedFromRaw?.isEmpty == false) ? mergedFromRaw : nil
            let shouldWrite = parsed["should_write_external_id"]?.boolValue ?? false
            let idempotentReplay = parsed["idempotent_replay"]?.boolValue ?? false

            let outcomeKind: ClaimOutcomeKind = (eventType == WebhookEventType.merged.rawValue) ? .merged : .promoted
            let rawOutcome = ClaimOutcome(
                outcome: outcomeKind,
                principalId: principalId,
                mergedFromPrincipalId: mergedFrom,
                provider: provider,
                providerUserId: providerUserId,
                contextJson: contextJson,
                shouldWriteExternalId: shouldWrite,
                idempotentReplay: idempotentReplay
            )

            if outcomeKind == .merged {
                guard let mergedFrom = mergedFrom else {
                    throw AnonSessionError(
                        status: 400,
                        code: "invalid_webhook_payload",
                        message: "principal.merged payload missing merged_from_principal_id"
                    )
                }
                return .merged(
                    PrincipalMergedWebhookEvent(
                        deliveryId: deliveryId,
                        principalId: principalId,
                        mergedFromPrincipalId: mergedFrom,
                        provider: provider,
                        userId: providerUserId,
                        context: JSONHelpers.parseContextJSON(contextJson),
                        raw: rawOutcome
                    )
                )
            }

            return .promoted(
                PrincipalPromotedWebhookEvent(
                    deliveryId: deliveryId,
                    principalId: principalId,
                    provider: provider,
                    userId: providerUserId,
                    context: JSONHelpers.parseContextJSON(contextJson),
                    shouldWriteExternalId: shouldWrite,
                    raw: rawOutcome
                )
            )

        default:
            let label = eventType.isEmpty ? "(missing)" : eventType
            throw AnonSessionError(
                status: 400,
                code: "unknown_webhook_event",
                message: "Unsupported X-AnonSession-Event header: \(label)"
            )
        }
    }

    /// Verifies an incoming webhook request with a UTF-8 body string and returns the typed ``AnonSessionWebhookEvent``.
    public static func verifyWebhookRequest(
        headers: [String: String],
        rawBody: String,
        secret: String,
        toleranceSec: Int64 = defaultToleranceSeconds,
        nowSec: Int64? = nil
    ) throws -> AnonSessionWebhookEvent {
        try verifyWebhookRequest(
            headers: headers,
            rawBody: Data(rawBody.utf8),
            secret: secret,
            toleranceSec: toleranceSec,
            nowSec: nowSec
        )
    }

    /// Verifies an incoming webhook request and dispatches it to matching typed handlers.
    ///
    /// - Parameters:
    ///   - headers: Incoming HTTP request headers.
    ///   - rawBody: Exact raw request body bytes received over the wire.
    ///   - secret: Project webhook signing secret (`whsec_...`).
    ///   - toleranceSec: Maximum allowed timestamp drift in seconds (default: `300`).
    ///   - nowSec: Optional Unix timestamp override in seconds.
    ///   - handlers: Optional typed event handlers (`onPromoted`, `onMerged`, `onExpired`, `onEvent`).
    /// - Returns: The verified ``AnonSessionWebhookEvent`` after all handlers complete.
    /// - Throws: ``AnonSessionError`` on verification/parsing errors, or any error thrown by a handler.
    @discardableResult
    public static func handleWebhook(
        headers: [String: String],
        rawBody: Data,
        secret: String,
        toleranceSec: Int64 = defaultToleranceSeconds,
        nowSec: Int64? = nil,
        handlers: WebhookHandlers
    ) async throws -> AnonSessionWebhookEvent {
        let event = try verifyWebhookRequest(
            headers: headers,
            rawBody: rawBody,
            secret: secret,
            toleranceSec: toleranceSec,
            nowSec: nowSec
        )

        switch event {
        case let .promoted(promoted):
            if let onPromoted = handlers.onPromoted {
                try await onPromoted(promoted)
            }
        case let .merged(merged):
            if let onMerged = handlers.onMerged {
                try await onMerged(merged)
            }
        case let .expired(expired):
            if let onExpired = handlers.onExpired {
                try await onExpired(expired)
            }
        }

        if let onEvent = handlers.onEvent {
            try await onEvent(event)
        }

        return event
    }

    /// Verifies an incoming webhook request with a UTF-8 body string and dispatches it to matching typed handlers.
    @discardableResult
    public static func handleWebhook(
        headers: [String: String],
        rawBody: String,
        secret: String,
        toleranceSec: Int64 = defaultToleranceSeconds,
        nowSec: Int64? = nil,
        handlers: WebhookHandlers
    ) async throws -> AnonSessionWebhookEvent {
        try await handleWebhook(
            headers: headers,
            rawBody: Data(rawBody.utf8),
            secret: secret,
            toleranceSec: toleranceSec,
            nowSec: nowSec,
            handlers: handlers
        )
    }

    internal static func timingSafeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else {
            return false
        }
        var diff: UInt8 = 0
        for (a, b) in zip(lhs, rhs) {
            diff |= a ^ b
        }
        return diff == 0
    }

    internal static func hexString<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 {
        let digits = Array("0123456789abcdef".utf8)
        var out = [UInt8]()
        for byte in bytes {
            out.append(digits[Int(byte >> 4)])
            out.append(digits[Int(byte & 0x0f)])
        }
        return String(decoding: out, as: UTF8.self)
    }
}
