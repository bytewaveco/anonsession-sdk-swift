import Foundation

/// Signing algorithm supported by AnonSession JWKS verification and key rotation.
public enum SigningAlg: String, Sendable, Equatable, Hashable, Codable, CaseIterable {
    /// ECDSA over P-256 with SHA-256 (`"ES256"`).
    case es256 = "ES256"
    /// Post-Quantum FIPS 204 ML-DSA-44 (`"ML-DSA-44"`, RFC 9964).
    case mlDsa44 = "ML-DSA-44"
    /// Post-Quantum FIPS 204 ML-DSA-65 (`"ML-DSA-65"`, RFC 9964).
    case mlDsa65 = "ML-DSA-65"
    /// RSASSA-PKCS1-v1_5 with SHA-256 (`"RS256"`).
    case rs256 = "RS256"
}

/// Refresh token transport mode for anonymous sessions.
public enum SessionTransport: String, Sendable, Equatable, Hashable, Codable {
    /// Stores the 32-byte opaque refresh token exclusively in an `HttpOnly` `as_refresh` cookie.
    case cookie = "cookie"
    /// Returns the opaque refresh token in JSON for cookie-hostile contexts (mobile apps, CLIs, extensions, agents).
    case bearer = "bearer"
}

/// Per-project abuse-protection policy enforced on public (`pk_...`) `POST /v1/sessions` requests.
public enum AbuseMode: String, Sendable, Equatable, Hashable, Codable {
    /// No challenge required.
    case none = "none"
    /// Adaptive risk-based challenge mode.
    case adaptive = "adaptive"
    /// Cloudflare Turnstile verification required.
    case turnstile = "turnstile"
    /// Stateless SHA-256 Proof-of-Work challenge required.
    case pow = "pow"
    /// Hybrid Cloudflare Turnstile or Proof-of-Work challenge required.
    case challenge = "challenge"
}

/// Account-upgrade claim ceremony mode supported by `POST /v1/claims/complete`.
public enum ClaimMode: String, Sendable, Equatable, Hashable, Codable {
    /// Same-browser OAuth redirect flow.
    case redirect = "redirect"
    /// In-page modal or embedded signup flow.
    case embedded = "embedded"
    /// Cross-context PKCE handoff flow (CLIs, extensions, mobile apps, agents).
    case handoff = "handoff"
    /// Long-lived deferred receipt email or SMS claim flow.
    case deferred = "deferred"
}

/// Lifecycle state of an AnonSession principal (`prn_...`).
public enum PrincipalStatus: String, Sendable, Equatable, Hashable, Codable {
    /// Active unclaimed anonymous principal.
    case active = "active"
    /// Promoted onto a newly registered account.
    case claimed = "claimed"
    /// Merged into an existing canonical account principal.
    case merged = "merged"
    /// Expired after passing its TTL without being claimed.
    case expired = "expired"
    /// Explicitly revoked.
    case revoked = "revoked"
}

/// Session precedence classification returned by ``AnonSessionPolicy/selectSessionKind(hasProviderUser:hasValidAnonClaims:)``.
public enum SessionKind: String, Sendable, Equatable, Hashable, Codable {
    /// Authenticated upstream provider user session.
    case authenticated = "authenticated"
    /// Locally verified anonymous session.
    case anonymous = "anonymous"
    /// Neither an authenticated nor an anonymous session is present.
    case none = "none"
}

/// Outcome kind indicating whether a claim promoted a new account or merged into an existing account.
public enum ClaimOutcomeKind: String, Sendable, Equatable, Hashable, Codable {
    /// A brand-new account adopted the guest `principal_id` with zero row migration.
    case promoted = "promoted"
    /// A guest session merged into an existing account whose rows should be re-parented.
    case merged = "merged"
}

/// Status of a PKCE cross-context handoff ticket.
public enum HandoffStatus: String, Sendable, Equatable, Hashable, Codable {
    /// Waiting for human confirmation in a browser.
    case pending = "pending"
    /// Redeemed and claimed into an authenticated account.
    case redeemed = "redeemed"
    /// Expired before being redeemed.
    case expired = "expired"
}

/// Event types delivered to project webhook endpoints with `X-AnonSession-Event` and `X-AnonSession-Signature`.
public enum WebhookEventType: String, Sendable, Equatable, Hashable, Codable {
    /// Emitted when a new account adopts a guest principal.
    case promoted = "principal.promoted"
    /// Emitted when a guest principal merges into an existing account.
    case merged = "principal.merged"
    /// Emitted when unclaimed anonymous principals pass their TTL.
    case expired = "principal.expired"
}

/// Stateless SHA-256 Proof-of-Work challenge returned by `POST /v1/challenges/pow`.
public struct PowChallengeResponse: Sendable, Equatable, Codable {
    /// HMAC-signed challenge string bound to project, difficulty, and expiry.
    public let challenge: String
    /// Required number of leading zero bits in `SHA-256("<challenge>:<nonce>")`.
    public let difficulty: Int
    /// Proof-of-Work algorithm identifier (`"sha256-leading-zero-bits"`).
    public let algorithm: String
    /// Unix timestamp (seconds) after which this challenge expires.
    public let expiresAt: Int64

    /// Creates a `PowChallengeResponse`.
    public init(challenge: String, difficulty: Int, algorithm: String, expiresAt: Int64) {
        self.challenge = challenge
        self.difficulty = difficulty
        self.algorithm = algorithm
        self.expiresAt = expiresAt
    }

    private enum CodingKeys: String, CodingKey {
        case challenge
        case difficulty
        case algorithm
        case expiresAt = "expires_at"
    }
}

/// Signed claims embedded inside an AnonSession anonymous access JWT.
public struct AnonJwtClaims: Sendable, Equatable, Codable {
    /// Project issuer URL (`https://<host>/v1/projects/<project_id>`).
    public let iss: String
    /// Stable canonical principal identifier (`prn_...`, 36-char UUIDv7).
    public let sub: String
    /// Target project identifier (`prj_...`).
    public let aud: String
    /// Issued-at Unix timestamp in seconds.
    public let iat: Int64
    /// Expiration Unix timestamp in seconds.
    public let exp: Int64
    /// Optional not-before Unix timestamp in seconds.
    public let nbf: Int64?
    /// Unique JWT identifier (`tok_...`).
    public let jti: String
    /// Discriminator marking this JWT as an anonymous session token (`true`).
    public let anon: Bool
    /// Refresh-token family/session identifier (`rfs_...`).
    public let sid: String
    /// Server-controlled immutable context object stamped into the JWT (max 512 bytes).
    public let ctx: JSONObject

    /// Creates an `AnonJwtClaims` instance.
    public init(
        iss: String,
        sub: String,
        aud: String,
        iat: Int64,
        exp: Int64,
        nbf: Int64? = nil,
        jti: String,
        anon: Bool = true,
        sid: String,
        ctx: JSONObject = [:]
    ) {
        self.iss = iss
        self.sub = sub
        self.aud = aud
        self.iat = iat
        self.exp = exp
        self.nbf = nbf
        self.jti = jti
        self.anon = anon
        self.sid = sid
        self.ctx = ctx
    }

    private enum CodingKeys: String, CodingKey {
        case iss, sub, aud, iat, exp, nbf, jti, anon, sid, ctx
    }

    /// Decodes `AnonJwtClaims`, accepting either a single string or string array for `aud` and defaulting missing `ctx` to `[:]`.
    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.iss = try container.decodeIfPresent(String.self, forKey: .iss) ?? ""
        self.sub = try container.decode(String.self, forKey: .sub)
        if let audString = try? container.decode(String.self, forKey: .aud) {
            self.aud = audString
        } else if let audArray = try? container.decode([String].self, forKey: .aud) {
            self.aud = audArray.first ?? ""
        } else {
            self.aud = ""
        }
        self.iat = try container.decodeIfPresent(Int64.self, forKey: .iat) ?? 0
        self.exp = try container.decode(Int64.self, forKey: .exp)
        self.nbf = try container.decodeIfPresent(Int64.self, forKey: .nbf)
        self.jti = try container.decodeIfPresent(String.self, forKey: .jti) ?? ""
        self.anon = try container.decodeIfPresent(Bool.self, forKey: .anon) ?? false
        self.sid = try container.decodeIfPresent(String.self, forKey: .sid) ?? ""
        self.ctx = try container.decodeIfPresent(JSONObject.self, forKey: .ctx) ?? [:]
    }
}

/// Response payload returned by `POST /v1/sessions`.
public struct MintSessionResponse: Sendable, Equatable, Codable {
    /// Canonical principal identifier (`prn_...`).
    public let principalId: String
    /// Short-lived signed Bearer JWT (`ES256`, `RS256`, `ML-DSA-44`, or `ML-DSA-65`).
    public let accessToken: String
    /// Rotating 32-byte opaque refresh token (`asr_...`), present in bearer mode and `nil` in cookie mode.
    public let refreshToken: String?
    /// Token scheme (always `"Bearer"`).
    public let tokenType: String
    /// Access token lifetime in seconds.
    public let expiresIn: Int64
    /// Access token expiry Unix timestamp in seconds.
    public let expiresAt: Int64
    /// Algorithm used to sign `accessToken`.
    public let alg: SigningAlg
    /// `true` when an existing active principal was returned via `dedupe_key`.
    public let deduped: Bool

    /// Creates a `MintSessionResponse`.
    public init(
        principalId: String,
        accessToken: String,
        refreshToken: String? = nil,
        tokenType: String = "Bearer",
        expiresIn: Int64,
        expiresAt: Int64,
        alg: SigningAlg,
        deduped: Bool = false
    ) {
        self.principalId = principalId
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.tokenType = tokenType
        self.expiresIn = expiresIn
        self.expiresAt = expiresAt
        self.alg = alg
        self.deduped = deduped
    }

    private enum CodingKeys: String, CodingKey {
        case principalId = "principal_id"
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case tokenType = "token_type"
        case expiresIn = "expires_in"
        case expiresAt = "expires_at"
        case alg
        case deduped
    }
}

/// Response payload returned by `POST /v1/sessions/refresh`.
public struct RefreshSessionResponse: Sendable, Equatable, Codable {
    /// Canonical principal identifier (`prn_...`).
    public let principalId: String
    /// Newly minted short-lived Bearer JWT.
    public let accessToken: String
    /// Newly rotated opaque refresh token (`asr_...`), present in bearer mode and `nil` in cookie mode.
    public let refreshToken: String?
    /// Token scheme (always `"Bearer"`).
    public let tokenType: String
    /// Access token lifetime in seconds.
    public let expiresIn: Int64
    /// Access token expiry Unix timestamp in seconds.
    public let expiresAt: Int64
    /// Algorithm used to sign `accessToken`.
    public let alg: SigningAlg

    /// Creates a `RefreshSessionResponse`.
    public init(
        principalId: String,
        accessToken: String,
        refreshToken: String? = nil,
        tokenType: String = "Bearer",
        expiresIn: Int64,
        expiresAt: Int64,
        alg: SigningAlg
    ) {
        self.principalId = principalId
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.tokenType = tokenType
        self.expiresIn = expiresIn
        self.expiresAt = expiresAt
        self.alg = alg
    }

    private enum CodingKeys: String, CodingKey {
        case principalId = "principal_id"
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case tokenType = "token_type"
        case expiresIn = "expires_in"
        case expiresAt = "expires_at"
        case alg
    }
}

/// Response payload returned by `POST /v1/claims/redirect`.
public struct RedirectClaimStarted: Sendable, Equatable, Codable {
    /// Claim ticket identifier (`clm_...`).
    public let ticketId: String
    /// Opaque OAuth `state` parameter bound to the caller's anonymous refresh session.
    public let state: String
    /// Ticket expiry Unix timestamp in seconds.
    public let expiresAt: Int64

    /// Creates a `RedirectClaimStarted`.
    public init(ticketId: String, state: String, expiresAt: Int64) {
        self.ticketId = ticketId
        self.state = state
        self.expiresAt = expiresAt
    }

    private enum CodingKeys: String, CodingKey {
        case ticketId = "ticket_id"
        case state
        case expiresAt = "expires_at"
    }
}

/// Response payload returned by `POST /v1/claims/handoff`.
public struct HandoffClaimStarted: Sendable, Equatable, Codable {
    /// Claim ticket identifier (`clm_...`) passed to `/v1/claims/handoff/poll`.
    public let handoffId: String
    /// Short human-enterable claim code (`XXXX-YYYY`) for browser confirmation.
    public let claimCode: String
    /// Handoff expiry Unix timestamp in seconds.
    public let expiresAt: Int64

    /// Creates a `HandoffClaimStarted`.
    public init(handoffId: String, claimCode: String, expiresAt: Int64) {
        self.handoffId = handoffId
        self.claimCode = claimCode
        self.expiresAt = expiresAt
    }

    private enum CodingKeys: String, CodingKey {
        case handoffId = "handoff_id"
        case claimCode = "claim_code"
        case expiresAt = "expires_at"
    }
}

/// Result of atomically claiming an anonymous principal into a full auth provider account.
public struct ClaimOutcome: Sendable, Equatable, Codable {
    /// `.promoted` when a brand-new account adopts the guest `principalId`; `.merged` when linking into an existing account.
    public let outcome: ClaimOutcomeKind
    /// Canonical surviving principal identifier (`prn_...`).
    public let principalId: String
    /// Previous anonymous principal identifier when `outcome == .merged`, or `nil` when promoted.
    public let mergedFromPrincipalId: String?
    /// Auth provider identifier (for example, `"workos"`, `"clerk"`, `"twitch"`).
    public let provider: String
    /// User identifier assigned by the upstream auth provider.
    public let providerUserId: String
    /// Raw JSON string of server-controlled context attached to the claimed principal.
    public let contextJson: String
    /// `true` when the host backend may persist `principalId` to the provider's `external_id`.
    public let shouldWriteExternalId: Bool
    /// `true` when this response is an idempotent replay of an already-completed claim.
    public let idempotentReplay: Bool

    /// Creates a `ClaimOutcome`.
    public init(
        outcome: ClaimOutcomeKind,
        principalId: String,
        mergedFromPrincipalId: String? = nil,
        provider: String,
        providerUserId: String,
        contextJson: String = "{}",
        shouldWriteExternalId: Bool = false,
        idempotentReplay: Bool = false
    ) {
        self.outcome = outcome
        self.principalId = principalId
        self.mergedFromPrincipalId = mergedFromPrincipalId
        self.provider = provider
        self.providerUserId = providerUserId
        self.contextJson = contextJson
        self.shouldWriteExternalId = shouldWriteExternalId
        self.idempotentReplay = idempotentReplay
    }

    private enum CodingKeys: String, CodingKey {
        case outcome
        case principalId = "principal_id"
        case mergedFromPrincipalId = "merged_from_principal_id"
        case provider
        case providerUserId = "provider_user_id"
        case contextJson = "context_json"
        case shouldWriteExternalId = "should_write_external_id"
        case idempotentReplay = "idempotent_replay"
    }
}

/// Response payload returned by `POST /v1/claims/handoff/poll`.
public struct HandoffPollResponse: Sendable, Equatable, Codable {
    /// Current status of the PKCE handoff ticket.
    public let status: HandoffStatus
    /// Completed claim outcome once `status == .redeemed`, otherwise `nil`.
    public let claim: ClaimOutcome?

    /// Creates a `HandoffPollResponse`.
    public init(status: HandoffStatus, claim: ClaimOutcome? = nil) {
        self.status = status
        self.claim = claim
    }
}

/// Response payload returned by `POST /v1/claims/deferred`.
public struct DeferredClaimCreated: Sendable, Equatable, Codable {
    /// Claim ticket identifier (`clm_...`).
    public let ticketId: String
    /// One-time deferred claim token (`dct_...`) suitable for receipt emails or SMS links.
    public let deferredToken: String
    /// Token expiry Unix timestamp in seconds.
    public let expiresAt: Int64

    /// Creates a `DeferredClaimCreated`.
    public init(ticketId: String, deferredToken: String, expiresAt: Int64) {
        self.ticketId = ticketId
        self.deferredToken = deferredToken
        self.expiresAt = expiresAt
    }

    private enum CodingKeys: String, CodingKey {
        case ticketId = "ticket_id"
        case deferredToken = "deferred_token"
        case expiresAt = "expires_at"
    }
}

/// Server-side principal record returned by `GET /v1/principals/:id` and `PATCH /v1/principals/:id/context`.
public struct PrincipalInfo: Sendable, Equatable, Codable {
    /// Principal identifier (`prn_...`).
    public let id: String
    /// Owning project identifier (`prj_...`).
    public let projectId: String
    /// Current principal lifecycle status.
    public let status: PrincipalStatus
    /// Target canonical principal identifier if `status == .merged`, otherwise `nil`.
    public let mergedIntoId: String?
    /// Raw JSON string of server-controlled context.
    public let contextJson: String
    /// Creation Unix timestamp in seconds.
    public let createdAt: Int64
    /// Last-seen Unix timestamp in seconds.
    public let lastSeenAt: Int64
    /// Expiry Unix timestamp in seconds for unclaimed anonymous principals.
    public let expiresAt: Int64
    /// Claim Unix timestamp in seconds, or `nil` if unclaimed.
    public let claimedAt: Int64?

    /// Creates a `PrincipalInfo`.
    public init(
        id: String,
        projectId: String,
        status: PrincipalStatus,
        mergedIntoId: String? = nil,
        contextJson: String = "{}",
        createdAt: Int64,
        lastSeenAt: Int64,
        expiresAt: Int64,
        claimedAt: Int64? = nil
    ) {
        self.id = id
        self.projectId = projectId
        self.status = status
        self.mergedIntoId = mergedIntoId
        self.contextJson = contextJson
        self.createdAt = createdAt
        self.lastSeenAt = lastSeenAt
        self.expiresAt = expiresAt
        self.claimedAt = claimedAt
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case projectId = "project_id"
        case status
        case mergedIntoId = "merged_into_id"
        case contextJson = "context_json"
        case createdAt = "created_at"
        case lastSeenAt = "last_seen_at"
        case expiresAt = "expires_at"
        case claimedAt = "claimed_at"
    }
}

/// Response payload returned by `POST /v1/principals/resolve`.
public struct ResolveProviderResponse: Sendable, Equatable, Codable {
    /// `true` when a `provider_links` mapping exists for `(provider, provider_user_id)`.
    public let found: Bool
    /// Canonical principal identifier (`prn_...`) when `found` is `true`, otherwise `nil`.
    public let principalId: String?
    /// Whether `external_id` write-back has been recorded as synced.
    public let externalIdSynced: Bool

    /// Creates a `ResolveProviderResponse`.
    public init(found: Bool, principalId: String? = nil, externalIdSynced: Bool = false) {
        self.found = found
        self.principalId = principalId
        self.externalIdSynced = externalIdSynced
    }

    private enum CodingKeys: String, CodingKey {
        case found
        case principalId = "principal_id"
        case externalIdSynced = "external_id_synced"
    }
}

/// Authenticated user details supplied by your existing auth library (WorkOS, Clerk, Auth0, custom auth, etc.).
public struct AuthenticatedUserInput: Sendable, Equatable {
    /// Stable provider slug stored in `provider_links` (for example, `"workos"`, `"clerk"`, `"twitch"`, `"custom"`).
    public let provider: String
    /// User identifier assigned by your auth system.
    public let userId: String
    /// Optional canonical AnonSession principal ID (`prn_...`) already stored on your provider's `external_id`.
    /// When present and prefixed with `prn_`, `resolve()` skips `/v1/principals/resolve` completely.
    public let externalId: String?
    /// Optional user email address used for deferred claim receipt verification when `emailVerified` is `true`.
    public let email: String?
    /// Whether your auth provider has verified ownership of `email`.
    public let emailVerified: Bool
    /// Optional active organization identifier carried through on the resolved session.
    public let orgId: String?

    /// Creates an `AuthenticatedUserInput`.
    public init(
        provider: String,
        userId: String,
        externalId: String? = nil,
        email: String? = nil,
        emailVerified: Bool = false,
        orgId: String? = nil
    ) {
        self.provider = provider
        self.userId = userId
        self.externalId = externalId
        self.email = email
        self.emailVerified = emailVerified
        self.orgId = orgId
    }
}

/// Verified anonymous session resolved locally from a Bearer JWT via cached JWKS.
public struct AnonymousSession: Sendable, Equatable {
    /// Stable canonical principal identifier (`prn_...`).
    public let principalId: String
    /// Server-controlled immutable context object embedded in the JWT (`ctx`).
    public let context: JSONObject
    /// Token expiration Unix timestamp in seconds.
    public let expiresAt: Int64
    /// Full verified anonymous JWT claims.
    public let claims: AnonJwtClaims

    /// Always `true` for anonymous sessions.
    public var isAnonymous: Bool { true }

    /// Creates an `AnonymousSession`.
    public init(
        principalId: String,
        context: JSONObject,
        expiresAt: Int64,
        claims: AnonJwtClaims
    ) {
        self.principalId = principalId
        self.context = context
        self.expiresAt = expiresAt
        self.claims = claims
    }
}

/// Authenticated user session paired with its canonical AnonSession `principalId`.
public struct AuthenticatedSession: Sendable, Equatable {
    /// Canonical surviving principal identifier (`prn_...` when linked, or `userId` when unlinked).
    public let principalId: String
    /// `true` when `principalId` resolved to a linked AnonSession `prn_...` principal.
    public let principalLinked: Bool
    /// Provider slug supplied by your auth system.
    public let provider: String
    /// User identifier supplied by your auth system.
    public let userId: String
    /// Active organization identifier, if supplied.
    public let orgId: String?
    /// User email address, if supplied.
    public let email: String?

    /// Always `false` for authenticated sessions.
    public var isAnonymous: Bool { false }

    /// Creates an `AuthenticatedSession`.
    public init(
        principalId: String,
        principalLinked: Bool,
        provider: String,
        userId: String,
        orgId: String? = nil,
        email: String? = nil
    ) {
        self.principalId = principalId
        self.principalLinked = principalLinked
        self.provider = provider
        self.userId = userId
        self.orgId = orgId
        self.email = email
    }
}

/// Unified session discriminated enum returned by ``AnonSessionServer/resolve(headers:authenticatedUser:)``.
public enum AppSession: Sendable, Equatable {
    /// Locally verified anonymous guest session.
    case anonymous(AnonymousSession)
    /// Authenticated provider session paired with its canonical AnonSession principal ID.
    case authenticated(AuthenticatedSession)

    /// Session kind discriminator (`.anonymous` or `.authenticated`).
    public var kind: SessionKind {
        switch self {
        case .anonymous: return .anonymous
        case .authenticated: return .authenticated
        }
    }

    /// Canonical surviving principal identifier for either session kind.
    public var principalId: String {
        switch self {
        case let .anonymous(session): return session.principalId
        case let .authenticated(session): return session.principalId
        }
    }

    /// `true` when this session represents an anonymous visitor.
    public var isAnonymous: Bool {
        if case .anonymous = self { return true }
        return false
    }

    /// Underlying ``AnonymousSession`` when `.anonymous`, otherwise `nil`.
    public var anonymous: AnonymousSession? {
        if case let .anonymous(session) = self { return session }
        return nil
    }

    /// Underlying ``AuthenticatedSession`` when `.authenticated`, otherwise `nil`.
    public var authenticated: AuthenticatedSession? {
        if case let .authenticated(session) = self { return session }
        return nil
    }
}

/// Single public key entry inside a JWKS document (supports RFC 7517 EC/RSA and RFC 9964 ML-DSA AKP keys).
public struct JwkKey: Sendable, Equatable, Codable {
    /// Key type (`"EC"`, `"RSA"`, or RFC 9964 `"AKP"` for ML-DSA).
    public let kty: String
    /// Key identifier (`kid`) matched against the JWT header.
    public let kid: String?
    /// Intended signing algorithm (`"ES256"`, `"RS256"`, `"ML-DSA-44"`, `"ML-DSA-65"`).
    public let alg: String?
    /// Intended key use (typically `"sig"`).
    public let use: String?
    /// Elliptic curve name for EC keys (for example, `"P-256"`).
    public let crv: String?
    /// Base64url-encoded EC `x` coordinate.
    public let x: String?
    /// Base64url-encoded EC `y` coordinate.
    public let y: String?
    /// Base64url-encoded RSA modulus.
    public let n: String?
    /// Base64url-encoded RSA public exponent.
    public let e: String?
    /// Base64url-encoded RFC 9964 AKP raw public key for `ML-DSA-44` (1312B) or `ML-DSA-65` (1952B).
    public let pub: String?

    /// Creates a `JwkKey`.
    public init(
        kty: String,
        kid: String? = nil,
        alg: String? = nil,
        use: String? = nil,
        crv: String? = nil,
        x: String? = nil,
        y: String? = nil,
        n: String? = nil,
        e: String? = nil,
        pub: String? = nil
    ) {
        self.kty = kty
        self.kid = kid
        self.alg = alg
        self.use = use
        self.crv = crv
        self.x = x
        self.y = y
        self.n = n
        self.e = e
        self.pub = pub
    }
}

/// JSON Web Key Set (JWKS) response document returned by `/.well-known/jwks.json`.
public struct JwksDocument: Sendable, Equatable, Codable {
    /// Active and retiring public keys published for the project.
    public let keys: [JwkKey]

    /// Creates a `JwksDocument`.
    public init(keys: [JwkKey]) {
        self.keys = keys
    }
}

/// Verified `principal.promoted` webhook event emitted when a new account adopts a guest principal.
public struct PrincipalPromotedWebhookEvent: Sendable, Equatable {
    /// Unique delivery identifier from `X-AnonSession-Delivery` (`evt_...`), if present.
    public let deliveryId: String?
    /// Canonical promoted principal identifier (`prn_...`).
    public let principalId: String
    /// Auth provider slug.
    public let provider: String
    /// Upstream provider user identifier.
    public let userId: String
    /// Parsed server-controlled JSON context attached to the promoted principal.
    public let context: JSONObject
    /// `true` when the host app may persist `principalId` to the provider's `external_id`.
    public let shouldWriteExternalId: Bool
    /// Raw ``ClaimOutcome`` payload delivered by AnonSession.
    public let raw: ClaimOutcome

    /// Creates a `PrincipalPromotedWebhookEvent`.
    public init(
        deliveryId: String?,
        principalId: String,
        provider: String,
        userId: String,
        context: JSONObject,
        shouldWriteExternalId: Bool,
        raw: ClaimOutcome
    ) {
        self.deliveryId = deliveryId
        self.principalId = principalId
        self.provider = provider
        self.userId = userId
        self.context = context
        self.shouldWriteExternalId = shouldWriteExternalId
        self.raw = raw
    }
}

/// Verified `principal.merged` webhook event emitted when a guest principal merges into an existing account.
public struct PrincipalMergedWebhookEvent: Sendable, Equatable {
    /// Unique delivery identifier from `X-AnonSession-Delivery` (`evt_...`), if present.
    public let deliveryId: String?
    /// Surviving canonical principal identifier (`prn_...`).
    public let principalId: String
    /// Guest principal identifier whose application rows should be re-parented (`prn_...`).
    public let mergedFromPrincipalId: String
    /// Auth provider slug.
    public let provider: String
    /// Upstream provider user identifier.
    public let userId: String
    /// Parsed server-controlled JSON context attached to the merged guest principal.
    public let context: JSONObject
    /// Raw ``ClaimOutcome`` payload delivered by AnonSession.
    public let raw: ClaimOutcome

    /// Creates a `PrincipalMergedWebhookEvent`.
    public init(
        deliveryId: String?,
        principalId: String,
        mergedFromPrincipalId: String,
        provider: String,
        userId: String,
        context: JSONObject,
        raw: ClaimOutcome
    ) {
        self.deliveryId = deliveryId
        self.principalId = principalId
        self.mergedFromPrincipalId = mergedFromPrincipalId
        self.provider = provider
        self.userId = userId
        self.context = context
        self.raw = raw
    }
}

/// Verified `principal.expired` webhook event emitted when unclaimed anonymous principals pass their TTL.
public struct PrincipalExpiredWebhookEvent: Sendable, Equatable {
    /// Unique delivery identifier from `X-AnonSession-Delivery` (`evt_...`), if present.
    public let deliveryId: String?
    /// Expired anonymous principal identifiers (`prn_...`) eligible for application data cleanup.
    public let principalIds: [String]

    /// Creates a `PrincipalExpiredWebhookEvent`.
    public init(deliveryId: String?, principalIds: [String]) {
        self.deliveryId = deliveryId
        self.principalIds = principalIds
    }
}

/// Discriminated enum of all verified AnonSession webhook events.
public enum AnonSessionWebhookEvent: Sendable, Equatable {
    /// A new account adopted a guest principal (`principal.promoted`).
    case promoted(PrincipalPromotedWebhookEvent)
    /// A guest principal merged into an existing account (`principal.merged`).
    case merged(PrincipalMergedWebhookEvent)
    /// Unclaimed anonymous principals expired (`principal.expired`).
    case expired(PrincipalExpiredWebhookEvent)

    /// Event type discriminator.
    public var type: WebhookEventType {
        switch self {
        case .promoted: return .promoted
        case .merged: return .merged
        case .expired: return .expired
        }
    }

    /// Delivery identifier from `X-AnonSession-Delivery`, if present.
    public var deliveryId: String? {
        switch self {
        case let .promoted(event): return event.deliveryId
        case let .merged(event): return event.deliveryId
        case let .expired(event): return event.deliveryId
        }
    }

    /// Underlying ``PrincipalPromotedWebhookEvent`` when `.promoted`, otherwise `nil`.
    public var promoted: PrincipalPromotedWebhookEvent? {
        if case let .promoted(event) = self { return event }
        return nil
    }

    /// Underlying ``PrincipalMergedWebhookEvent`` when `.merged`, otherwise `nil`.
    public var merged: PrincipalMergedWebhookEvent? {
        if case let .merged(event) = self { return event }
        return nil
    }

    /// Underlying ``PrincipalExpiredWebhookEvent`` when `.expired`, otherwise `nil`.
    public var expired: PrincipalExpiredWebhookEvent? {
        if case let .expired(event) = self { return event }
        return nil
    }
}
