import Foundation

/// Rejection reason returned by ``AnonSessionPolicy/validateJwtHeaderPolicy(headerAlg:headerKid:jwkAlg:)``.
public enum JwtHeaderPolicyRejection: String, Sendable, Equatable, Hashable {
    /// The JWT header is missing `alg` or `kid`.
    case missingJwtHeader = "missing_jwt_header"
    /// The JWT header `alg` is not in AnonSession's strict allowlist.
    case disallowedAlg = "disallowed_alg"
    /// The JWT header `alg` disagrees with the matched JWK's `alg`.
    case algMismatch = "alg_mismatch"
}

/// Outcome of validating a JWT header against allowed signing algorithms and the matched JWK.
public enum JwtHeaderPolicyResult: Sendable, Equatable {
    /// Header validation succeeded.
    case ok
    /// Header validation failed with a machine-readable rejection reason.
    case rejected(JwtHeaderPolicyRejection)

    /// `true` when header validation succeeded.
    public var isOK: Bool {
        if case .ok = self { return true }
        return false
    }

    /// Machine-readable rejection code, or `nil` when valid.
    public var code: String? {
        if case let .rejected(reason) = self { return reason.rawValue }
        return nil
    }
}

/// Rejection reason returned by ``AnonSessionPolicy/validateJwtClaimsPolicy(_:config:)``.
public enum JwtClaimsPolicyRejection: String, Sendable, Equatable, Hashable {
    /// Required `exp` claim is missing.
    case missingExp = "missing_exp"
    /// Token `exp` is in the past beyond allowed clock tolerance.
    case tokenExpired = "token_expired"
    /// Token `nbf` is in the future beyond allowed clock tolerance.
    case tokenNotYetValid = "token_not_yet_valid"
    /// Token `iss` does not match the expected issuer.
    case invalidIssuer = "invalid_issuer"
    /// Token `aud` does not match the expected project identifier.
    case invalidAudience = "invalid_audience"
    /// Token `sub` is missing or empty.
    case missingSubject = "missing_subject"
    /// Token `anon` claim is not `true` when anonymous tokens are required.
    case notAnonymous = "not_anonymous"
}

/// Outcome of validating decoded JWT claims against expiry, issuer, audience, subject, and `anon` policies.
public enum JwtClaimsPolicyResult: Sendable, Equatable {
    /// All claim policy checks passed.
    case ok
    /// Claim policy validation failed with the first failing rejection reason.
    case rejected(JwtClaimsPolicyRejection)

    /// `true` when claim validation succeeded.
    public var isOK: Bool {
        if case .ok = self { return true }
        return false
    }

    /// Machine-readable rejection code, or `nil` when valid.
    public var code: String? {
        if case let .rejected(reason) = self { return reason.rawValue }
        return nil
    }
}

/// Normalized claim fields evaluated by ``AnonSessionPolicy/validateJwtClaimsPolicy(_:config:)``.
public struct JwtClaimsPolicyInput: Sendable, Equatable {
    /// Token expiry Unix timestamp in seconds.
    public let exp: Int64?
    /// Optional not-before Unix timestamp in seconds.
    public let nbf: Int64?
    /// Token issuer (`iss`) claim.
    public let iss: String?
    /// Pre-evaluated audience match result (`true` when `aud` contains the expected project ID).
    public let audMatch: Bool
    /// Subject (`sub`) claim carrying the principal ID.
    public let sub: String?
    /// Anonymous session discriminator (`anon`) claim.
    public let anon: Bool?

    /// Creates a `JwtClaimsPolicyInput`.
    public init(
        exp: Int64? = nil,
        nbf: Int64? = nil,
        iss: String? = nil,
        audMatch: Bool = true,
        sub: String? = nil,
        anon: Bool? = nil
    ) {
        self.exp = exp
        self.nbf = nbf
        self.iss = iss
        self.audMatch = audMatch
        self.sub = sub
        self.anon = anon
    }
}

/// Policy parameters controlling JWT claim validation.
public struct JwtClaimsPolicyConfig: Sendable, Equatable {
    /// Current wall-clock Unix timestamp in seconds.
    public let nowSec: Int64
    /// Allowed clock-skew leeway in seconds (negative values clamp to `0`).
    public let clockToleranceSec: Int64
    /// Optional required issuer string.
    public let expectedIssuer: String?
    /// Whether audience matching (`audMatch`) is required.
    public let requireAudience: Bool
    /// Whether `claims.anon == true` is required.
    public let requireAnon: Bool
    /// Whether a finite `exp` claim is required.
    public let requireExp: Bool

    /// Creates a `JwtClaimsPolicyConfig`.
    public init(
        nowSec: Int64,
        clockToleranceSec: Int64 = 30,
        expectedIssuer: String? = nil,
        requireAudience: Bool = false,
        requireAnon: Bool = false,
        requireExp: Bool = false
    ) {
        self.nowSec = nowSec
        self.clockToleranceSec = clockToleranceSec
        self.expectedIssuer = expectedIssuer
        self.requireAudience = requireAudience
        self.requireAnon = requireAnon
        self.requireExp = requireExp
    }
}

/// Inputs evaluated by ``AnonSessionPolicy/shouldRetryWithPow(_:)``.
public struct AutoPowRetryContext: Sendable, Equatable {
    /// Whether automatic Proof-of-Work solving is enabled on the client.
    public let autoPow: Bool
    /// Whether the caller already supplied a Cloudflare Turnstile token on the failed attempt.
    public let hasTurnstileToken: Bool
    /// HTTP status code returned by `POST /v1/sessions`.
    public let status: Int
    /// Machine-readable AnonSession error code from the rejected mint response.
    public let errorCode: String

    /// Creates an `AutoPowRetryContext`.
    public init(
        autoPow: Bool,
        hasTurnstileToken: Bool,
        status: Int,
        errorCode: String
    ) {
        self.autoPow = autoPow
        self.hasTurnstileToken = hasTurnstileToken
        self.status = status
        self.errorCode = errorCode
    }
}

/// Pure, side-effect-free protocol and security policy predicates shared across all AnonSession SDKs.
public enum AnonSessionPolicy: Sendable {
    /// Signing algorithms accepted by AnonSession JWKS verification (`ES256`, `ML-DSA-44`, `ML-DSA-65`, `RS256`).
    public static let allowedSigningAlgs: [SigningAlg] = [
        .es256,
        .mlDsa44,
        .mlDsa65,
        .rs256,
    ]

    /// Checks whether a JWT header `alg` is in AnonSession's allowlist, preventing algorithm-confusion attacks.
    ///
    /// - Parameter alg: Algorithm identifier from the JWT header.
    /// - Returns: `true` if `alg` is one of `"ES256"`, `"ML-DSA-44"`, `"ML-DSA-65"`, or `"RS256"`.
    public static func isAllowedSigningAlg(_ alg: String) -> Bool {
        SigningAlg(rawValue: alg) != nil
    }

    /// Validates JWT header `alg` and `kid` presence, allowlist membership, and JWK algorithm agreement.
    ///
    /// - Parameters:
    ///   - headerAlg: `alg` field from the decoded JWT header.
    ///   - headerKid: `kid` field from the decoded JWT header.
    ///   - jwkAlg: Optional `alg` declared on the matched JWK entry.
    /// - Returns: `.ok` when valid, or `.rejected(_)` with the exact rejection reason.
    public static func validateJwtHeaderPolicy(
        headerAlg: String?,
        headerKid: String?,
        jwkAlg: String?
    ) -> JwtHeaderPolicyResult {
        guard let alg = headerAlg, !alg.isEmpty, let kid = headerKid, !kid.isEmpty else {
            return .rejected(.missingJwtHeader)
        }
        guard isAllowedSigningAlg(alg) else {
            return .rejected(.disallowedAlg)
        }
        if let jwkAlg = jwkAlg, !jwkAlg.isEmpty, jwkAlg != alg {
            return .rejected(.algMismatch)
        }
        return .ok
    }

    /// Evaluates decoded JWT claims against expiry, not-before, issuer, audience, subject, and anonymous-token rules.
    ///
    /// - Parameters:
    ///   - claims: Normalized claims extracted from the verified JWT payload.
    ///   - config: Current clock and policy expectations.
    /// - Returns: `.ok` when all policy checks pass, or `.rejected(_)` for the first failing check.
    public static func validateJwtClaimsPolicy(
        _ claims: JwtClaimsPolicyInput,
        config: JwtClaimsPolicyConfig
    ) -> JwtClaimsPolicyResult {
        let tolerance = max(0, config.clockToleranceSec)

        if config.requireExp && claims.exp == nil {
            return .rejected(.missingExp)
        }
        if let exp = claims.exp {
            let (expWithTol, overflow) = exp.addingReportingOverflow(tolerance)
            if !overflow && expWithTol < config.nowSec {
                return .rejected(.tokenExpired)
            }
        }
        if let nbf = claims.nbf {
            let (nbfWithTol, overflow) = nbf.subtractingReportingOverflow(tolerance)
            if !overflow && nbfWithTol > config.nowSec {
                return .rejected(.tokenNotYetValid)
            }
        }
        if let expectedIssuer = config.expectedIssuer, claims.iss != expectedIssuer {
            return .rejected(.invalidIssuer)
        }
        if config.requireAudience && !claims.audMatch {
            return .rejected(.invalidAudience)
        }
        guard let sub = claims.sub, !sub.isEmpty else {
            return .rejected(.missingSubject)
        }
        if config.requireAnon && claims.anon != true {
            return .rejected(.notAnonymous)
        }
        return .ok
    }

    /// Checks whether an `X-AnonSession-Signature` webhook timestamp falls within the allowed replay window.
    ///
    /// - Parameters:
    ///   - timestamp: Unix timestamp (seconds) parsed from the `t=` signature parameter.
    ///   - nowSec: Current wall-clock Unix timestamp in seconds.
    ///   - toleranceSec: Maximum permitted clock drift in seconds (must be non-negative).
    /// - Returns: `true` if `timestamp > 0`, `toleranceSec >= 0`, and `|nowSec - timestamp| <= toleranceSec`.
    public static func isWebhookTimestampValid(
        timestamp: Int64,
        nowSec: Int64,
        toleranceSec: Int64
    ) -> Bool {
        guard timestamp > 0, toleranceSec >= 0 else {
            return false
        }
        let delta: UInt64 = nowSec >= timestamp
            ? UInt64(bitPattern: nowSec &- timestamp)
            : UInt64(bitPattern: timestamp &- nowSec)
        return delta <= UInt64(toleranceSec)
    }

    /// Counts the exact number of leading zero bits in a single unsigned byte (`0...255`).
    ///
    /// - Parameter byte: Unsigned byte value.
    /// - Returns: Number of leading zero bits (`0...8`).
    public static func leadingZeroBitsByte(_ byte: UInt8) -> Int {
        byte.leadingZeroBitCount
    }

    /// Counts the exact number of leading zero bits across the first four bytes of a SHA-256 digest.
    ///
    /// - Parameters:
    ///   - b0: First digest byte.
    ///   - b1: Second digest byte.
    ///   - b2: Third digest byte.
    ///   - b3: Fourth digest byte.
    /// - Returns: Total leading zero bits across the 32-bit prefix (`0...32`).
    public static func leadingZeroBits4(
        _ b0: UInt8,
        _ b1: UInt8,
        _ b2: UInt8,
        _ b3: UInt8
    ) -> Int {
        if b0 != 0 { return leadingZeroBitsByte(b0) }
        if b1 != 0 { return 8 + leadingZeroBitsByte(b1) }
        if b2 != 0 { return 16 + leadingZeroBitsByte(b2) }
        return 24 + leadingZeroBitsByte(b3)
    }

    /// Determines whether the client must refresh or mint a new Bearer access token before use.
    ///
    /// - Parameters:
    ///   - hasToken: `true` when an in-memory access token and principal ID are currently cached.
    ///   - expiresAt: Cached access token expiration Unix timestamp in seconds.
    ///   - nowSec: Current wall-clock Unix timestamp in seconds.
    ///   - leewaySec: Early-refresh buffer in seconds (negative values clamp to `0`).
    /// - Returns: `true` when the client must refresh or mint a fresh session.
    public static func shouldRefreshAccessToken(
        hasToken: Bool,
        expiresAt: Int64,
        nowSec: Int64,
        leewaySec: Int64
    ) -> Bool {
        guard hasToken else { return true }
        let safeLeeway = max(0, leewaySec)
        let (refreshAt, overflow) = expiresAt.subtractingReportingOverflow(safeLeeway)
        if overflow { return true }
        return refreshAt <= nowSec
    }

    /// Determines whether ``AnonSessionClient`` should automatically fetch and solve a Proof-of-Work challenge.
    ///
    /// - Parameter context: Client configuration and HTTP failure details from the initial mint attempt.
    /// - Returns: `true` only on `403 pow_required` or `403 challenge_required` when `autoPow` is enabled and no Turnstile token was sent.
    public static func shouldRetryWithPow(_ context: AutoPowRetryContext) -> Bool {
        context.autoPow
            && !context.hasTurnstileToken
            && context.status == 403
            && (context.errorCode == "pow_required" || context.errorCode == "challenge_required")
    }

    /// Resolves unified session precedence so authenticated provider users never downgrade to anonymous sessions.
    ///
    /// - Parameters:
    ///   - hasProviderUser: `true` when the upstream auth provider verified an authenticated user session.
    ///   - hasValidAnonClaims: `true` when a valid anonymous Bearer JWT was verified locally via JWKS.
    /// - Returns: `.authenticated`, `.anonymous`, or `.none`.
    public static func selectSessionKind(
        hasProviderUser: Bool,
        hasValidAnonClaims: Bool
    ) -> SessionKind {
        if hasProviderUser { return .authenticated }
        if hasValidAnonClaims { return .anonymous }
        return .none
    }

    /// Determines whether a refresh error definitively means the anonymous session is absent or dead
    /// and it is safe to mint a replacement identity (as opposed to transient 5xx, 429, or network errors).
    ///
    /// - Parameters:
    ///   - status: HTTP status code returned by `POST /v1/sessions/refresh`.
    ///   - code: Machine-readable AnonSession error code.
    /// - Returns: `true` only on definitive `401` refresh-token authentication failures.
    public static func isDefinitiveRefreshAuthError(status: Int, code: String) -> Bool {
        guard status == 401 else { return false }
        switch code {
        case "missing_refresh_token",
             "invalid_refresh_token",
             "refresh_token_expired",
             "refresh_token_revoked",
             "refresh_token_reused",
             "principal_not_active":
            return true
        default:
            return false
        }
    }

    /// Checks whether a provider email address may be sent as `verified_email` on a deferred claim.
    ///
    /// - Parameters:
    ///   - email: Email address returned by the upstream auth provider.
    ///   - emailVerified: Provider's `email_verified` flag.
    /// - Returns: `true` only when `emailVerified == true` and `email` is non-empty.
    public static func canSendVerifiedEmail(email: String?, emailVerified: Bool?) -> Bool {
        extractVerifiedEmail(email: email, emailVerified: emailVerified) != nil
    }

    /// Returns the provider email address for deferred-claim verification only when the provider verified ownership.
    ///
    /// - Parameters:
    ///   - email: Email address returned by the upstream auth provider.
    ///   - emailVerified: Provider's `email_verified` flag.
    /// - Returns: The email string only when `emailVerified == true` and `email` is non-empty; otherwise `nil`.
    public static func extractVerifiedEmail(email: String?, emailVerified: Bool?) -> String? {
        guard emailVerified == true, let email = email, !email.isEmpty else {
            return nil
        }
        return email
    }

    /// Checks whether an identifier is an AnonSession canonical principal ID (`prn_...`).
    ///
    /// - Parameter value: Candidate identifier string.
    /// - Returns: `true` when `value` starts with `"prn_"` and has characters after the prefix.
    public static func isCanonicalPrincipalId(_ value: String?) -> Bool {
        guard let value = value else { return false }
        return value.count > 4 && value.hasPrefix("prn_")
    }

    /// Resolves the canonical principal ID for an authenticated provider user.
    ///
    /// Only accepts `externalId` when it carries an AnonSession `prn_...` identifier so unrelated
    /// pre-existing customer `external_id` values never shadow a linked AnonSession principal.
    ///
    /// - Parameters:
    ///   - externalId: Principal ID read directly from the provider's `external_id` claim, if present.
    ///   - resolvedLinkId: Principal ID resolved from AnonSession `provider_links`, if found.
    ///   - providerUserId: Fallback upstream provider user identifier.
    /// - Returns: The highest-precedence canonical identifier (`prn_` `externalId` > `resolvedLinkId` > `providerUserId`).
    public static func resolveAuthenticatedPrincipalId(
        externalId: String?,
        resolvedLinkId: String?,
        providerUserId: String
    ) -> String {
        if let externalId = externalId, isCanonicalPrincipalId(externalId) {
            return externalId
        }
        if let resolvedLinkId = resolvedLinkId, !resolvedLinkId.isEmpty {
            return resolvedLinkId
        }
        return providerUserId
    }
}
