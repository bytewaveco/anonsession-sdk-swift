import Crypto
import _CryptoExtras
import Foundation

/// RFC 4648 base64url encoding and decoding helpers.
public enum Base64URL: Sendable {
    /// Decodes an RFC 4648 base64url string (with or without padding) into raw bytes.
    ///
    /// - Parameter input: Base64url-encoded string.
    /// - Returns: Decoded raw bytes.
    /// - Throws: ``AnonSessionError`` with status `401` and code `"malformed_jwt"` when the input is invalid base64url.
    public static func decode(_ input: String) throws -> Data {
        var normalized = input
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = normalized.count % 4
        if remainder == 1 {
            throw AnonSessionError(
                status: 401,
                code: "malformed_jwt",
                message: "Invalid base64url length"
            )
        }
        if remainder > 0 {
            normalized.append(String(repeating: "=", count: 4 - remainder))
        }
        guard let data = Data(base64Encoded: normalized) else {
            throw AnonSessionError(
                status: 401,
                code: "malformed_jwt",
                message: "Invalid base64url encoding"
            )
        }
        return data
    }

    /// Encodes raw bytes into an unpadded RFC 4648 base64url string.
    ///
    /// - Parameter data: Raw bytes to encode.
    /// - Returns: Unpadded base64url-encoded string.
    public static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

/// Unverified claims peeked from a compact JWT payload strictly for pre-verification routing.
///
/// Never trust returned values for authorization decisions; always verify cryptographically via ``JwksVerifier``.
public struct UnverifiedJwtPeek: Sendable, Equatable {
    /// Unverified `iss` claim, if present.
    public let iss: String?
    /// Unverified `aud` claim normalized to an array of strings, if present.
    public let aud: [String]?
    /// Unverified `anon` claim, if present.
    public let anon: Bool?

    /// Creates an `UnverifiedJwtPeek`.
    public init(iss: String? = nil, aud: [String]? = nil, anon: Bool? = nil) {
        self.iss = iss
        self.aud = aud
        self.anon = anon
    }
}

/// Custom signature verification callback used to plug in or override JWS signature verification
/// (for example, supplying a post-quantum `ML-DSA-44` / `ML-DSA-65` implementation).
public typealias CustomVerifyAlgorithm = @Sendable (
    _ alg: String,
    _ jwk: JwkKey,
    _ signingInput: Data,
    _ signature: Data
) async throws -> Bool

/// Configuration options for ``JwksVerifier``.
public struct JwksVerifierOptions: Sendable {
    /// Project JWKS endpoint URL (`https://<host>/v1/projects/<project_id>/.well-known/jwks.json`).
    public let jwksURL: String
    /// Optional expected `iss` claim value enforced during verification.
    public let expectedIssuer: String?
    /// Optional expected `aud` claim value (typically the project ID `prj_...`).
    public let expectedAudience: String?
    /// In-memory JWKS cache lifetime in milliseconds (default: `300_000` / 5 minutes).
    public let cacheTtlMs: Int64
    /// Maximum age in milliseconds to serve stale cached keys during upstream outages (default: `3_600_000` / 1 hour).
    public let maxStaleMs: Int64
    /// Minimum cooldown in milliseconds between forced JWKS refetches triggered by an unknown `kid` (default: `30_000` / 30 seconds).
    /// Pass `0` or a negative value to disable cooldown.
    public let kidMissCooldownMs: Int64
    /// Minimum backoff in milliseconds before retrying a failed upstream refresh while serving eligible stale keys (default: `30_000` / 30 seconds).
    /// Pass `0` or a negative value to disable failure backoff.
    public let failureBackoffMs: Int64
    /// Allowed clock-skew tolerance in seconds for `exp` and `nbf` checks (default: `30`).
    public let clockToleranceSeconds: Int64
    /// Injectable HTTP transport (defaults to an isolated ``URLSessionHTTPTransport``).
    public let transport: (any AnonSessionHTTPTransport)?
    /// Optional custom signature verifier override (`@Sendable`), enabling pluggable `ML-DSA-44` / `ML-DSA-65` verification.
    public let verifyAlgorithm: CustomVerifyAlgorithm?
    /// Optional wall-clock override returning current Unix time in milliseconds (primarily for deterministic tests).
    public let nowMs: (@Sendable () -> Int64)?

    /// Creates a `JwksVerifierOptions` configuration.
    public init(
        jwksURL: String,
        expectedIssuer: String? = nil,
        expectedAudience: String? = nil,
        cacheTtlMs: Int64 = 5 * 60 * 1_000,
        maxStaleMs: Int64 = 60 * 60 * 1_000,
        kidMissCooldownMs: Int64 = 30 * 1_000,
        failureBackoffMs: Int64 = 30 * 1_000,
        clockToleranceSeconds: Int64 = 30,
        transport: (any AnonSessionHTTPTransport)? = nil,
        verifyAlgorithm: CustomVerifyAlgorithm? = nil,
        nowMs: (@Sendable () -> Int64)? = nil
    ) {
        self.jwksURL = jwksURL
        self.expectedIssuer = expectedIssuer
        self.expectedAudience = expectedAudience
        self.cacheTtlMs = cacheTtlMs
        self.maxStaleMs = maxStaleMs
        self.kidMissCooldownMs = kidMissCooldownMs
        self.failureBackoffMs = failureBackoffMs
        self.clockToleranceSeconds = clockToleranceSeconds
        self.transport = transport
        self.verifyAlgorithm = verifyAlgorithm
        self.nowMs = nowMs
    }
}

/// Per-call validation options for ``JwksVerifier/verify(_:as:options:)``.
public struct VerifyJwtOptions: Sendable, Equatable {
    /// Require the verified JWT payload to include `anon == true`.
    public let requireAnon: Bool
    /// Require the verified JWT payload to include a numeric `exp` claim.
    public let requireExp: Bool
    /// Optional Unix timestamp override in seconds (defaults to current clock).
    public let nowSec: Int64?

    /// Creates a `VerifyJwtOptions` configuration.
    public init(
        requireAnon: Bool = false,
        requireExp: Bool = false,
        nowSec: Int64? = nil
    ) {
        self.requireAnon = requireAnon
        self.requireExp = requireExp
        self.nowSec = nowSec
    }
}

/// Decodes a compact JWT's payload without verifying its signature strictly for pre-verification routing.
///
/// Never trust returned values for authorization decisions; always verify cryptographically via ``JwksVerifier``.
///
/// - Parameter token: Compact three-segment JWT string.
/// - Returns: Minimal unverified routing fields, or `nil` if the token is not a well-formed JWT.
public func peekUnverifiedJwtClaims(_ token: String) -> UnverifiedJwtPeek? {
    let parts = token.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 3, !parts[1].isEmpty,
          let payloadData = try? Base64URL.decode(String(parts[1])),
          let decoded = try? JSONDecoder().decode(JSONValue.self, from: payloadData),
          case let .object(obj) = decoded else {
        return nil
    }

    let iss = obj["iss"]?.stringValue
    let anon = obj["anon"]?.boolValue
    var aud: [String]?
    if let single = obj["aud"]?.stringValue {
        aud = [single]
    } else if let array = obj["aud"]?.arrayValue {
        var strings: [String] = []
        var allStrings = true
        for item in array {
            if let s = item.stringValue {
                strings.append(s)
            } else {
                allStrings = false
                break
            }
        }
        if allStrings {
            aud = strings
        }
    }

    return UnverifiedJwtPeek(iss: iss, aud: aud, anon: anon)
}

/// Zero-hop local JWKS verifier actor supporting `ES256`, `RS256`, and pluggable RFC 9964 Post-Quantum `ML-DSA-44` / `ML-DSA-65`.
///
/// Caches keys in memory, coalesces concurrent refreshes via a single-flight `Task`, joins active refreshes
/// on concurrent unknown-`kid` misses before applying cooldown, and backs off failed upstream refreshes while
/// serving eligible stale keys.
public actor JwksVerifier {
    /// Expected raw public key byte size for RFC 9964 `ML-DSA-44` (`1312` bytes).
    public static let mlDsa44PublicKeyBytes = 1312
    /// Expected raw public key byte size for RFC 9964 `ML-DSA-65` (`1952` bytes).
    public static let mlDsa65PublicKeyBytes = 1952

    private let jwksURL: String
    private let expectedIssuer: String?
    private let expectedAudience: String?
    private let cacheTtlMs: Int64
    private let maxStaleMs: Int64
    private let kidMissCooldownMs: Int64
    private let failureBackoffMs: Int64
    private let clockToleranceSeconds: Int64
    private let transport: any AnonSessionHTTPTransport
    private let customVerify: CustomVerifyAlgorithm?
    private let clockMs: @Sendable () -> Int64

    private var cachedKeys: [String: JwkKey] = [:]
    private var cachedAtMs: Int64?
    private var lastForcedRefreshAtMs: Int64?
    private var lastFailedRefreshAtMs: Int64?
    private var inflightRefresh: Task<Void, Error>?
    private var inflightRefreshSeq: UInt64 = 0

    /// Creates a local JWKS verifier bound to a project's `/.well-known/jwks.json` endpoint.
    ///
    /// - Parameter options: JWKS endpoint URL, expected issuer/audience, cache TTLs, transport, and optional custom verifier.
    public init(options: JwksVerifierOptions) {
        self.jwksURL = options.jwksURL
        self.expectedIssuer = options.expectedIssuer
        self.expectedAudience = options.expectedAudience
        self.cacheTtlMs = options.cacheTtlMs > 0 ? options.cacheTtlMs : 5 * 60 * 1_000
        self.maxStaleMs = options.maxStaleMs > 0 ? options.maxStaleMs : 60 * 60 * 1_000
        self.kidMissCooldownMs = max(0, options.kidMissCooldownMs)
        self.failureBackoffMs = max(0, options.failureBackoffMs)
        self.clockToleranceSeconds = max(0, options.clockToleranceSeconds)
        self.transport = options.transport ?? URLSessionHTTPTransport()
        self.customVerify = options.verifyAlgorithm
        self.clockMs = options.nowMs ?? { Int64(Date().timeIntervalSince1970 * 1_000) }
    }

    /// Fetches and replaces the cached JWKS key map from `jwksURL`, coalescing concurrent refreshes into a single network call.
    ///
    /// - Throws: ``AnonSessionError`` with code `"jwks_fetch_failed"` when the fetch or JSON decode fails.
    public func refreshKeys() async throws {
        let task = getOrStartRefreshTask()
        try await task.value
    }

    private func getOrStartRefreshTask() -> Task<Void, Error> {
        if let existing = inflightRefresh {
            return existing
        }

        inflightRefreshSeq &+= 1
        let seq = inflightRefreshSeq
        let transport = self.transport
        let jwksURL = self.jwksURL

        let task = Task<Void, Error> {
            do {
                let keys = try await Self.fetchKeys(transport: transport, jwksURL: jwksURL)
                self.finishRefreshSuccess(seq: seq, keys: keys)
            } catch {
                self.finishRefreshFailure(seq: seq)
                throw error
            }
        }
        inflightRefresh = task
        return task
    }

    private func isInFailureBackoff(now: Int64) -> Bool {
        guard failureBackoffMs > 0,
              !cachedKeys.isEmpty,
              let cachedAt = cachedAtMs,
              (now &- cachedAt) <= maxStaleMs,
              let failedAt = lastFailedRefreshAtMs else {
            return false
        }
        return (now &- failedAt) < failureBackoffMs
    }

    private func finishRefreshSuccess(seq: UInt64, keys: [String: JwkKey]) {
        cachedKeys = keys
        cachedAtMs = clockMs()
        lastFailedRefreshAtMs = nil
        if inflightRefreshSeq == seq {
            inflightRefresh = nil
        }
    }

    private func finishRefreshFailure(seq: UInt64) {
        lastFailedRefreshAtMs = clockMs()
        if inflightRefreshSeq == seq {
            inflightRefresh = nil
        }
    }

    private static func fetchKeys(
        transport: any AnonSessionHTTPTransport,
        jwksURL: String
    ) async throws -> [String: JwkKey] {
        guard let url = URL(string: jwksURL) else {
            throw AnonSessionError(
                status: 500,
                code: "jwks_fetch_failed",
                message: "Invalid JWKS URL: \(jwksURL)"
            )
        }

        let request = AnonSessionHTTPRequest(
            method: "GET",
            url: url,
            headers: ["Accept": "application/jwk-set+json, application/json"],
            includeCookies: false
        )

        let response: AnonSessionHTTPResponse
        do {
            response = try await transport.send(request)
        } catch let error as AnonSessionError {
            throw AnonSessionError(
                status: error.status == 499 ? 503 : error.status,
                code: "jwks_fetch_failed",
                message: "JWKS fetch failed: \(error.message)"
            )
        } catch {
            throw AnonSessionError(
                status: 503,
                code: "jwks_fetch_failed",
                message: "JWKS fetch failed: \(error.localizedDescription)"
            )
        }

        guard (200...299).contains(response.statusCode) else {
            throw AnonSessionError(
                status: response.statusCode,
                code: "jwks_fetch_failed",
                message: "JWKS fetch failed (\(response.statusCode))"
            )
        }

        let document: JwksDocument
        do {
            document = try JSONDecoder().decode(JwksDocument.self, from: response.body)
        } catch {
            throw AnonSessionError(
                status: 502,
                code: "jwks_fetch_failed",
                message: "JWKS JSON parse failed: \(error.localizedDescription)"
            )
        }

        var next: [String: JwkKey] = [:]
        next.reserveCapacity(document.keys.count)
        for key in document.keys {
            if let kid = key.kid, !kid.isEmpty {
                next[kid] = key
            }
        }
        return next
    }

    private func getKey(kid: String) async throws -> JwkKey? {
        let now = clockMs()
        let hasKeys = !cachedKeys.isEmpty
        let age: Int64 = cachedAtMs.map { now &- $0 } ?? Int64.max
        let stale = cachedAtMs == nil || age > cacheTtlMs
        let inFailureBackoff = isInFailureBackoff(now: now)

        if hasKeys && (!stale || inFailureBackoff), let key = cachedKeys[kid] {
            return key
        }

        if (!hasKeys || stale) && !inFailureBackoff {
            let flight = getOrStartRefreshTask()
            do {
                try await flight.value
            } catch {
                let stillHasKeys = !cachedKeys.isEmpty
                let stillWithinMaxStale = cachedAtMs.map { (clockMs() &- $0) <= maxStaleMs } ?? false
                if !stillHasKeys || !stillWithinMaxStale {
                    throw error
                }
            }
            if let key = cachedKeys[kid] {
                return key
            }
        }

        // Missing kid path: first join any active inflightRefresh before checking cooldown/backoff
        // so concurrent callers verifying a newly rotated key do not falsely receive unknown_kid.
        if let activeFlight = inflightRefresh {
            _ = try? await activeFlight.value
            if let key = cachedKeys[kid] {
                return key
            }
        }

        let nowAfter = clockMs()
        if isInFailureBackoff(now: nowAfter) {
            return nil
        }

        let canForce = kidMissCooldownMs <= 0
            || lastForcedRefreshAtMs == nil
            || (nowAfter &- lastForcedRefreshAtMs!) >= kidMissCooldownMs
        guard canForce else {
            return nil
        }

        // Atomically update lastForcedRefreshAtMs and reserve inflightRefresh before suspending.
        lastForcedRefreshAtMs = nowAfter
        let forcedFlight = getOrStartRefreshTask()
        do {
            try await forcedFlight.value
        } catch {
            return nil
        }
        return cachedKeys[kid]
    }

    /// Verifies a compact JWS/JWT signature and validates header, expiry, not-before, issuer, audience, and subject claims.
    ///
    /// - Parameters:
    ///   - token: Compact three-segment JWT string (`header.payload.signature`).
    ///   - claimsType: Expected `Decodable` claims type (defaults to ``AnonJwtClaims``).
    ///   - options: Per-call claim enforcement flags (`requireAnon`, `requireExp`, `nowSec`).
    /// - Returns: Verified and decoded JWT claims payload.
    /// - Throws: ``AnonSessionError`` when malformed, disallowed, invalid signature, or failing claim policy checks.
    public func verify<T: Decodable & Sendable>(
        _ token: String,
        as claimsType: T.Type = T.self,
        options: VerifyJwtOptions = VerifyJwtOptions()
    ) async throws -> T {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, !parts[0].isEmpty, !parts[1].isEmpty, !parts[2].isEmpty else {
            throw AnonSessionError(status: 401, code: "malformed_jwt", message: "JWT must have 3 segments")
        }

        let headerSegment = String(parts[0])
        let payloadSegment = String(parts[1])
        let signatureSegment = String(parts[2])

        let headerData = try Base64URL.decode(headerSegment)
        let header: JwtHeader
        do {
            header = try JSONDecoder().decode(JwtHeader.self, from: headerData)
        } catch {
            throw AnonSessionError(
                status: 401,
                code: "malformed_jwt",
                message: "JWT header is not valid base64url JSON"
            )
        }

        let preCheck = AnonSessionPolicy.validateJwtHeaderPolicy(
            headerAlg: header.alg,
            headerKid: header.kid,
            jwkAlg: nil
        )
        if case let .rejected(reason) = preCheck {
            throw AnonSessionError(
                status: 401,
                code: reason.rawValue,
                message: "Invalid JWT header (\(reason.rawValue))"
            )
        }

        let alg = header.alg!
        let kid = header.kid!

        guard let jwk = try await getKey(kid: kid) else {
            throw AnonSessionError(
                status: 401,
                code: "unknown_kid",
                message: "Unknown signing key: \(kid)"
            )
        }

        let jwkCheck = AnonSessionPolicy.validateJwtHeaderPolicy(
            headerAlg: alg,
            headerKid: kid,
            jwkAlg: jwk.alg
        )
        if case let .rejected(reason) = jwkCheck {
            throw AnonSessionError(
                status: 401,
                code: reason.rawValue,
                message: "JWT alg does not match JWK alg"
            )
        }

        let signature = try Base64URL.decode(signatureSegment)
        let signingInput = Data("\(headerSegment).\(payloadSegment)".utf8)

        let valid: Bool
        if let customVerify = customVerify {
            valid = try await customVerify(alg, jwk, signingInput, signature)
        } else {
            valid = try Self.verifySignatureWithKey(
                alg: alg,
                jwk: jwk,
                signingInput: signingInput,
                signature: signature
            )
        }

        guard valid else {
            throw AnonSessionError(
                status: 401,
                code: "invalid_signature",
                message: "JWT signature verification failed"
            )
        }

        let payloadData = try Base64URL.decode(payloadSegment)
        let rawPayloadValue: JSONValue
        do {
            rawPayloadValue = try JSONDecoder().decode(JSONValue.self, from: payloadData)
        } catch {
            throw AnonSessionError(
                status: 401,
                code: "malformed_jwt",
                message: "JWT payload is not valid base64url JSON"
            )
        }

        guard case let .object(rawClaims) = rawPayloadValue else {
            throw AnonSessionError(
                status: 401,
                code: "malformed_jwt",
                message: "JWT payload must be a JSON object"
            )
        }

        let audMatch: Bool
        if let expectedAudience = expectedAudience, !expectedAudience.isEmpty {
            if let audString = rawClaims["aud"]?.stringValue {
                audMatch = audString == expectedAudience
            } else if let audArray = rawClaims["aud"]?.arrayValue {
                audMatch = audArray.contains { $0.stringValue == expectedAudience }
            } else {
                audMatch = false
            }
        } else {
            audMatch = true
        }

        let nowSec = options.nowSec ?? (clockMs() / 1_000)
        let claimsCheck = AnonSessionPolicy.validateJwtClaimsPolicy(
            JwtClaimsPolicyInput(
                exp: rawClaims["exp"]?.int64Value,
                nbf: rawClaims["nbf"]?.int64Value,
                iss: rawClaims["iss"]?.stringValue,
                audMatch: audMatch,
                sub: rawClaims["sub"]?.stringValue,
                anon: rawClaims["anon"]?.boolValue
            ),
            config: JwtClaimsPolicyConfig(
                nowSec: nowSec,
                clockToleranceSec: clockToleranceSeconds,
                expectedIssuer: expectedIssuer,
                requireAudience: expectedAudience != nil && !expectedAudience!.isEmpty,
                requireAnon: options.requireAnon,
                requireExp: options.requireExp
            )
        )

        if case let .rejected(reason) = claimsCheck {
            throw AnonSessionError(
                status: 401,
                code: reason.rawValue,
                message: "JWT claim validation failed (\(reason.rawValue))"
            )
        }

        do {
            return try JSONDecoder().decode(T.self, from: payloadData)
        } catch {
            throw AnonSessionError(
                status: 401,
                code: "malformed_jwt",
                message: "JWT claims decode failed: \(error.localizedDescription)"
            )
        }
    }

    /// Verifies a compact anonymous Bearer JWT (enforcing `anon == true`, `exp`, `iss`, `aud`, and `sub`) and returns ``AnonJwtClaims``.
    ///
    /// - Parameters:
    ///   - token: Compact three-segment anonymous JWT string.
    ///   - nowSec: Optional Unix timestamp override in seconds.
    /// - Returns: Verified ``AnonJwtClaims``.
    /// - Throws: ``AnonSessionError`` on verification or policy failure.
    public func verifyAnonToken(_ token: String, nowSec: Int64? = nil) async throws -> AnonJwtClaims {
        try await verify(
            token,
            as: AnonJwtClaims.self,
            options: VerifyJwtOptions(requireAnon: true, requireExp: true, nowSec: nowSec)
        )
    }

    /// Verifies a raw JWS signature against a ``JwkKey`` for `ES256`, `RS256`, `ML-DSA-44`, or `ML-DSA-65`.
    ///
    /// - Parameters:
    ///   - alg: JWS algorithm string (`"ES256"`, `"RS256"`, `"ML-DSA-44"`, `"ML-DSA-65"`).
    ///   - jwk: Public JWK entry.
    ///   - signingInput: ASCII bytes of `"<header>.<payload>"`.
    ///   - signature: Decoded JWS signature bytes.
    /// - Returns: `true` if the signature is cryptographically valid; `false` if invalid.
    /// - Throws: ``AnonSessionError`` with status `501` and code `"pqc_runtime_unsupported"` for `ML-DSA-44` / `ML-DSA-65` without a custom verifier.
    public static func verifySignatureWithKey(
        alg: String,
        jwk: JwkKey,
        signingInput: Data,
        signature: Data
    ) throws -> Bool {
        guard let signingAlg = SigningAlg(rawValue: alg) else {
            return false
        }

        switch signingAlg {
        case .es256:
            guard jwk.kty == "EC",
                  jwk.crv == nil || jwk.crv == "P-256",
                  let xStr = jwk.x, !xStr.isEmpty,
                  let yStr = jwk.y, !yStr.isEmpty,
                  signature.count == 64,
                  let xBytes = try? Base64URL.decode(xStr),
                  let yBytes = try? Base64URL.decode(yStr),
                  !xBytes.isEmpty, xBytes.count <= 32,
                  !yBytes.isEmpty, yBytes.count <= 32 else {
                return false
            }

            var rawPublicKey = Data()
            rawPublicKey.reserveCapacity(64)
            if xBytes.count < 32 {
                rawPublicKey.append(Data(repeating: 0, count: 32 - xBytes.count))
            }
            rawPublicKey.append(xBytes)
            if yBytes.count < 32 {
                rawPublicKey.append(Data(repeating: 0, count: 32 - yBytes.count))
            }
            rawPublicKey.append(yBytes)

            guard let publicKey = try? P256.Signing.PublicKey(rawRepresentation: rawPublicKey),
                  let ecdsaSignature = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else {
                return false
            }
            return publicKey.isValidSignature(ecdsaSignature, for: signingInput)

        case .rs256:
            guard jwk.kty == "RSA",
                  let nStr = jwk.n, !nStr.isEmpty,
                  let eStr = jwk.e, !eStr.isEmpty,
                  !signature.isEmpty,
                  let nBytes = try? Base64URL.decode(nStr),
                  let eBytes = try? Base64URL.decode(eStr),
                  !nBytes.isEmpty, !eBytes.isEmpty else {
                return false
            }

            guard let publicKey = try? _RSA.Signing.PublicKey(n: nBytes, e: eBytes) else {
                return false
            }
            let rsaSignature = _RSA.Signing.RSASignature(rawRepresentation: signature)
            let digest = SHA256.hash(data: signingInput)
            return publicKey.isValidSignature(rsaSignature, for: digest, padding: .insecurePKCS1v1_5)

        case .mlDsa44:
            guard jwk.kty == "AKP",
                  let pubStr = jwk.pub, !pubStr.isEmpty,
                  let rawPub = try? Base64URL.decode(pubStr),
                  rawPub.count == mlDsa44PublicKeyBytes else {
                return false
            }
            throw AnonSessionError(
                status: 501,
                code: "pqc_runtime_unsupported",
                message: "Runtime does not natively support ML-DSA-44; supply verifyAlgorithm in JwksVerifierOptions"
            )

        case .mlDsa65:
            guard jwk.kty == "AKP",
                  let pubStr = jwk.pub, !pubStr.isEmpty,
                  let rawPub = try? Base64URL.decode(pubStr),
                  rawPub.count == mlDsa65PublicKeyBytes else {
                return false
            }
            throw AnonSessionError(
                status: 501,
                code: "pqc_runtime_unsupported",
                message: "Runtime does not natively support ML-DSA-65; supply verifyAlgorithm in JwksVerifierOptions"
            )
        }
    }
}

private struct JwtHeader: Decodable {
    let alg: String?
    let kid: String?
}
