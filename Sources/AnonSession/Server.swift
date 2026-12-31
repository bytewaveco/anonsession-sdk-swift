import Foundation

/// Event payload passed to ``AnonSessionServerOptions/onPromote`` when a new account adopts a guest principal.
public struct PromoteHookEvent: Sendable, Equatable {
    /// Canonical principal identifier promoted onto the new account (`prn_...`).
    public let principalId: String
    /// Provider slug supplied during the claim.
    public let provider: String
    /// User identifier in your auth system.
    public let userId: String
    /// Server-controlled JSON context originally attached to the anonymous principal.
    public let context: JSONObject
    /// `true` when the host app may persist `principalId` to the provider's `external_id`.
    public let shouldWriteExternalId: Bool
    /// Full ``ClaimOutcome`` returned by AnonSession.
    public let outcome: ClaimOutcome

    /// Creates a `PromoteHookEvent`.
    public init(
        principalId: String,
        provider: String,
        userId: String,
        context: JSONObject,
        shouldWriteExternalId: Bool,
        outcome: ClaimOutcome
    ) {
        self.principalId = principalId
        self.provider = provider
        self.userId = userId
        self.context = context
        self.shouldWriteExternalId = shouldWriteExternalId
        self.outcome = outcome
    }
}

/// Event payload passed to ``AnonSessionServerOptions/onMerge`` when a guest merges into an existing account.
public struct MergeHookEvent: Sendable, Equatable {
    /// Anonymous principal identifier whose rows should be re-parented (`prn_...`).
    public let fromPrincipalId: String
    /// Existing account's canonical surviving principal identifier (`prn_...`).
    public let toPrincipalId: String
    /// Provider slug supplied during the claim.
    public let provider: String
    /// User identifier in your auth system.
    public let userId: String
    /// Server-controlled JSON context originally attached to the merged anonymous principal.
    public let context: JSONObject
    /// Full ``ClaimOutcome`` returned by AnonSession.
    public let outcome: ClaimOutcome

    /// Creates a `MergeHookEvent`.
    public init(
        fromPrincipalId: String,
        toPrincipalId: String,
        provider: String,
        userId: String,
        context: JSONObject,
        outcome: ClaimOutcome
    ) {
        self.fromPrincipalId = fromPrincipalId
        self.toPrincipalId = toPrincipalId
        self.provider = provider
        self.userId = userId
        self.context = context
        self.outcome = outcome
    }
}

/// Configuration options for ``AnonSessionServer``.
public struct AnonSessionServerOptions: Sendable {
    /// Base URL of the AnonSession API (default: ``defaultAnonSessionBaseURL``).
    public let baseURL: String
    /// Project identifier (`prj_...`) used for JWKS discovery and JWT `aud` validation.
    public let projectId: String
    /// Project secret key (`sk_...`) used for privileged server-side calls.
    public let secretKey: String
    /// Optional expected JWT `iss` claim override (default: `"{baseURL}/v1/projects/{projectId}"`).
    public let expectedIssuer: String?
    /// Optional default webhook signing secret (`whsec_...`) used by `verifyWebhook` and `handleWebhook`.
    public let webhookSecret: String?
    /// Optional hook invoked when a new account adopts an anonymous principal (zero row migration needed).
    public let onPromote: (@Sendable (PromoteHookEvent) async throws -> Void)?
    /// Optional hook invoked when a guest merges into an existing account so rows can be re-parented.
    public let onMerge: (@Sendable (MergeHookEvent) async throws -> Void)?
    /// Whether to invoke `onPromote` / `onMerge` hooks on idempotent claim replays (default: `true` for failure recovery).
    public let runHooksOnReplay: Bool
    /// Injectable HTTP transport (defaults to an isolated ``URLSessionHTTPTransport`` with cookies disabled).
    public let transport: (any AnonSessionHTTPTransport)?
    /// Optional custom JWS signature verifier callback (for pluggable `ML-DSA-44` / `ML-DSA-65`).
    public let verifyAlgorithm: CustomVerifyAlgorithm?
    /// Optional wall-clock override returning current Unix time in milliseconds (primarily for deterministic tests).
    public let nowMs: (@Sendable () -> Int64)?

    /// Creates an `AnonSessionServerOptions` configuration.
    public init(
        baseURL: String = defaultAnonSessionBaseURL,
        projectId: String,
        secretKey: String,
        expectedIssuer: String? = nil,
        webhookSecret: String? = nil,
        onPromote: (@Sendable (PromoteHookEvent) async throws -> Void)? = nil,
        onMerge: (@Sendable (MergeHookEvent) async throws -> Void)? = nil,
        runHooksOnReplay: Bool = true,
        transport: (any AnonSessionHTTPTransport)? = nil,
        verifyAlgorithm: CustomVerifyAlgorithm? = nil,
        nowMs: (@Sendable () -> Int64)? = nil
    ) {
        self.baseURL = baseURL
        self.projectId = projectId
        self.secretKey = secretKey
        self.expectedIssuer = expectedIssuer
        self.webhookSecret = webhookSecret
        self.onPromote = onPromote
        self.onMerge = onMerge
        self.runHooksOnReplay = runHooksOnReplay
        self.transport = transport
        self.verifyAlgorithm = verifyAlgorithm
        self.nowMs = nowMs
    }
}

/// Options for server-side anonymous session minting via ``AnonSessionServer/mintSession(_:)``.
public struct ServerMintSessionOptions: Sendable, Equatable {
    /// Refresh-token transport mode (default: `.bearer`).
    public let transport: SessionTransport
    /// Trusted server-controlled JSON context stamped into the signed JWT `ctx` claim (max 512 bytes serialized).
    public let context: JSONObject?
    /// Optional deterministic deduplication key returning the same active principal across reconnects.
    public let dedupeKey: String?

    /// Creates a `ServerMintSessionOptions` configuration.
    public init(
        transport: SessionTransport = .bearer,
        context: JSONObject? = nil,
        dedupeKey: String? = nil
    ) {
        self.transport = transport
        self.context = context
        self.dedupeKey = dedupeKey
    }
}

/// Server-minted session credentials paired with any `Set-Cookie` header to forward to the browser.
public struct MintedSession: Sendable, Equatable {
    /// Minted session credentials returned by `POST /v1/sessions`.
    public let session: MintSessionResponse
    /// Optional `Set-Cookie` header returned by AnonSession (present in cookie transport mode).
    public let setCookie: String?

    /// Creates a `MintedSession`.
    public init(session: MintSessionResponse, setCookie: String?) {
        self.session = session
        self.setCookie = setCookie
    }
}

/// Options for starting a redirect claim intent via ``AnonSessionServer/startRedirectClaim(headers:options:)``.
public struct StartRedirectClaimOptions: Sendable, Equatable {
    /// Explicit opaque refresh token override when not read from the `as_refresh` cookie.
    public let refreshToken: String?

    /// Creates a `StartRedirectClaimOptions` configuration.
    public init(refreshToken: String? = nil) {
        self.refreshToken = refreshToken
    }
}

/// Options for creating a long-lived deferred claim token via ``AnonSessionServer/createDeferredClaim(principalId:options:)``.
public struct CreateDeferredClaimOptions: Sendable, Equatable {
    /// Optional token lifetime in seconds (defaults to project TTL when `nil`).
    public let ttlSeconds: Int64?
    /// Optional expected email address enforced when the deferred receipt link is redeemed.
    public let expectedEmail: String?

    /// Creates a `CreateDeferredClaimOptions` configuration.
    public init(ttlSeconds: Int64? = nil, expectedEmail: String? = nil) {
        self.ttlSeconds = ttlSeconds
        self.expectedEmail = expectedEmail
    }
}

/// Options passed to ``AnonSessionServer/claim(headers:options:)`` for all four claim flows
/// (`redirect`, `embedded`, `handoff`, and `deferred`).
public struct ClaimOptions: Sendable, Equatable {
    /// Auth provider slug (for example, `"workos"`, `"clerk"`, `"twitch"`).
    public let provider: String
    /// User identifier assigned by your auth system.
    public let userId: String
    /// Optional canonical `prn_...` ID already stored on your provider's `external_id`.
    public let externalId: String?
    /// Optional user email address.
    public let email: String?
    /// Whether your auth provider verified ownership of `email`.
    public let emailVerified: Bool
    /// Flow A (`redirect`): opaque OAuth `state` parameter returned by `startRedirectClaim`.
    public let state: String?
    /// Flow C (`handoff`): human-entered claim code (`XXXX-YYYY`) created by `client.startHandoff()`.
    public let claimCode: String?
    /// Flow D (`deferred`): one-time deferred claim token (`dct_...`) created by `createDeferredClaim`.
    public let deferredToken: String?
    /// Flow D (`deferred`): set `true` to bypass the `expectedEmail` guard on redemption.
    public let skipEmailCheck: Bool
    /// Flows A & B (`redirect`, `embedded`): explicit opaque refresh token override when not read from `as_refresh`.
    public let refreshToken: String?

    /// Creates a `ClaimOptions` configuration.
    public init(
        provider: String,
        userId: String,
        externalId: String? = nil,
        email: String? = nil,
        emailVerified: Bool = false,
        state: String? = nil,
        claimCode: String? = nil,
        deferredToken: String? = nil,
        skipEmailCheck: Bool = false,
        refreshToken: String? = nil
    ) {
        self.provider = provider
        self.userId = userId
        self.externalId = externalId
        self.email = email
        self.emailVerified = emailVerified
        self.state = state
        self.claimCode = claimCode
        self.deferredToken = deferredToken
        self.skipEmailCheck = skipEmailCheck
        self.refreshToken = refreshToken
    }
}

/// Normalized result returned by ``AnonSessionServer/claim(headers:options:)``.
public struct ClaimResult: Sendable, Equatable {
    /// `.promoted` when a new account adopts the guest principal; `.merged` when linking into an existing account.
    public let outcome: ClaimOutcomeKind
    /// Canonical surviving principal identifier (`prn_...`).
    public let principalId: String
    /// Guest principal identifier whose rows should be re-parented on merge, or `nil`.
    public let mergedFromPrincipalId: String?
    /// Auth provider slug.
    public let provider: String
    /// User identifier in your auth system.
    public let userId: String
    /// Parsed server-controlled JSON context originally attached to the claimed principal.
    public let context: JSONObject
    /// `true` when the host app may persist `principalId` to the provider's `external_id`.
    public let shouldWriteExternalId: Bool
    /// `true` when this response is an idempotent replay of an already-completed claim.
    public let idempotentReplay: Bool
    /// `Set-Cookie` header value clearing `as_refresh` on browser redirect/embedded claims, or `nil`.
    public let clearCookieHeader: String?
    /// Raw API ``ClaimOutcome`` payload.
    public let raw: ClaimOutcome

    /// Creates a `ClaimResult`.
    public init(
        outcome: ClaimOutcomeKind,
        principalId: String,
        mergedFromPrincipalId: String?,
        provider: String,
        userId: String,
        context: JSONObject,
        shouldWriteExternalId: Bool,
        idempotentReplay: Bool,
        clearCookieHeader: String?,
        raw: ClaimOutcome
    ) {
        self.outcome = outcome
        self.principalId = principalId
        self.mergedFromPrincipalId = mergedFromPrincipalId
        self.provider = provider
        self.userId = userId
        self.context = context
        self.shouldWriteExternalId = shouldWriteExternalId
        self.idempotentReplay = idempotentReplay
        self.clearCookieHeader = clearCookieHeader
        self.raw = raw
    }
}

/// Per-call overrides for ``AnonSessionServer/verifyWebhook(headers:rawBody:options:)`` and
/// ``AnonSessionServer/handleWebhook(headers:rawBody:options:handlers:)``.
public struct ServerWebhookOptions: Sendable, Equatable {
    /// Optional webhook secret override (defaults to ``AnonSessionServerOptions/webhookSecret``).
    public let secret: String?
    /// Maximum allowed timestamp drift in seconds (default: `300`).
    public let toleranceSec: Int64
    /// Optional Unix timestamp override in seconds (primarily for deterministic tests).
    public let nowSec: Int64?

    /// Creates a `ServerWebhookOptions` configuration.
    public init(
        secret: String? = nil,
        toleranceSec: Int64 = AnonSessionWebhook.defaultToleranceSeconds,
        nowSec: Int64? = nil
    ) {
        self.secret = secret
        self.toleranceSec = toleranceSec
        self.nowSec = nowSec
    }
}

private struct CachedProviderLink: Sendable {
    let principalId: String
    let cachedAtMs: Int64
}

/// Non-invasive, provider-agnostic server actor for AnonSession (Vapor, Hummingbird, AWS Lambda, or custom Swift backends).
///
/// Verifies anonymous JWTs locally with zero network hops, pairs with any existing auth library (or no auth at all)
/// via ``resolve(headers:authenticatedUser:)``, runs all four atomic claim flows via ``claim(headers:options:)``,
/// and verifies signed webhook events via ``verifyWebhook(headers:rawBody:options:)`` and ``handleWebhook(headers:rawBody:options:handlers:)``.
public actor AnonSessionServer {
    private static let linkCacheTtlMs: Int64 = 60_000

    private let http: AnonHTTPClient
    private let jwks: JwksVerifier
    private let webhookSecret: String?
    private let onPromote: (@Sendable (PromoteHookEvent) async throws -> Void)?
    private let onMerge: (@Sendable (MergeHookEvent) async throws -> Void)?
    private let runHooksOnReplay: Bool
    private let clockMs: @Sendable () -> Int64

    private var resolvedLinkCache: [String: CachedProviderLink] = [:]

    /// Creates a provider-agnostic `AnonSessionServer` bound to your project.
    ///
    /// - Parameter options: Project ID, secret key, optional API base URL, webhook secret, and promote/merge hooks.
    public init(options: AnonSessionServerOptions) {
        let rawBase = options.baseURL.isEmpty ? defaultAnonSessionBaseURL : options.baseURL
        let baseURL = AnonHTTPClient.trimTrailingSlashes(rawBase)
        let transport = options.transport ?? URLSessionHTTPTransport()
        let expectedIssuer = options.expectedIssuer ?? "\(baseURL)/v1/projects/\(options.projectId)"

        // Strict cookie isolation: server HTTP client never persists or replays cookies across requests.
        self.http = AnonHTTPClient(
            baseURL: baseURL,
            apiKey: options.secretKey,
            transport: transport,
            persistCookies: false
        )
        self.jwks = JwksVerifier(
            options: JwksVerifierOptions(
                jwksURL: "\(baseURL)/v1/projects/\(options.projectId)/.well-known/jwks.json",
                expectedIssuer: expectedIssuer,
                expectedAudience: options.projectId,
                transport: transport,
                verifyAlgorithm: options.verifyAlgorithm,
                nowMs: options.nowMs
            )
        )
        self.webhookSecret = options.webhookSecret
        self.onPromote = options.onPromote
        self.onMerge = options.onMerge
        self.runHooksOnReplay = options.runHooksOnReplay
        self.clockMs = options.nowMs ?? { Int64(Date().timeIntervalSince1970 * 1_000) }
    }

    /// Verifies an anonymous Bearer JWT locally against the cached project JWKS, enforcing `anon == true`, `exp`, `iss`, and `aud`.
    ///
    /// - Parameter token: Compact anonymous JWT string.
    /// - Returns: Verified ``AnonJwtClaims``.
    /// - Throws: ``AnonSessionError`` when malformed, expired, not anonymous, or failing signature/claim checks.
    public func verifyToken(_ token: String) async throws -> AnonJwtClaims {
        try await jwks.verifyAnonToken(token)
    }

    /// Extracts and locally verifies an anonymous `Authorization: Bearer` JWT from incoming HTTP headers with zero upstream hops.
    ///
    /// - Parameter headers: Incoming HTTP request headers.
    /// - Returns: Verified ``AnonymousSession``, or `nil` when absent or invalid.
    public func verifyHeaders(_ headers: [String: String]) async -> AnonymousSession? {
        guard let bearer = AnonSessionHTTPHeaders.extractBearer(from: headers) else {
            return nil
        }
        guard let claims = try? await verifyToken(bearer) else {
            return nil
        }
        return AnonymousSession(
            principalId: claims.sub,
            context: claims.ctx,
            expiresAt: claims.exp,
            claims: claims
        )
    }

    /// Resolves a single canonical ``AppSession`` (`.authenticated` or `.anonymous`) from incoming HTTP headers
    /// and an optional authenticated user from your existing auth system.
    ///
    /// Authenticated users always take precedence over anonymous Bearer tokens.
    /// When `authenticatedUser.externalId` is a canonical `prn_...` ID, `/v1/principals/resolve` is skipped completely.
    ///
    /// - Parameters:
    ///   - headers: Incoming HTTP request headers.
    ///   - authenticatedUser: Optional authenticated user resolved by your auth stack, or `nil` for guest-only routes.
    /// - Returns: Unified ``AppSession``, or `nil` when neither an authenticated user nor a valid anonymous token is present.
    /// - Throws: ``AnonSessionError`` when `/v1/principals/resolve` fails without a cached fallback entry.
    public func resolveHeaders(
        _ headers: [String: String],
        authenticatedUser: AuthenticatedUserInput? = nil
    ) async throws -> AppSession? {
        if let user = authenticatedUser,
           AnonSessionPolicy.selectSessionKind(hasProviderUser: true, hasValidAnonClaims: false) == .authenticated {
            let canonicalExternalId = AnonSessionPolicy.isCanonicalPrincipalId(user.externalId)
                ? user.externalId
                : nil
            let resolvedLinkId: String? = if canonicalExternalId != nil {
                nil
            } else {
                try await resolveCanonicalPrincipalId(provider: user.provider, userId: user.userId)
            }
            let principalId = AnonSessionPolicy.resolveAuthenticatedPrincipalId(
                externalId: canonicalExternalId,
                resolvedLinkId: resolvedLinkId,
                providerUserId: user.userId
            )

            return .authenticated(
                AuthenticatedSession(
                    principalId: principalId,
                    principalLinked: canonicalExternalId != nil || resolvedLinkId != nil,
                    provider: user.provider,
                    userId: user.userId,
                    orgId: user.orgId,
                    email: user.email
                )
            )
        }

        guard let guest = await verifyHeaders(headers) else {
            return nil
        }
        return .anonymous(guest)
    }

    /// Alias for ``resolveHeaders(_:authenticatedUser:)`` resolving a unified ``AppSession`` from headers and optional authenticated user.
    ///
    /// - Parameters:
    ///   - headers: Incoming HTTP request headers.
    ///   - authenticatedUser: Optional authenticated user resolved by your auth stack.
    /// - Returns: Unified ``AppSession``, or `nil` when neither session is present.
    public func resolve(
        headers: [String: String],
        authenticatedUser: AuthenticatedUserInput? = nil
    ) async throws -> AppSession? {
        try await resolveHeaders(headers, authenticatedUser: authenticatedUser)
    }

    /// Mints an anonymous session from a trusted backend using `sk_...` (bypasses Turnstile, PoW, and IP rate limits).
    ///
    /// - Parameter options: Optional transport, server-controlled JWT context, and deterministic deduplication key.
    /// - Returns: ``MintedSession`` pairing the minted session with any `Set-Cookie` header to forward to the browser.
    /// - Throws: ``AnonSessionError`` on serialization, network, or API errors.
    public func mintSession(
        _ options: ServerMintSessionOptions = ServerMintSessionOptions()
    ) async throws -> MintedSession {
        var body: JSONObject = ["transport": .string(options.transport.rawValue)]
        if let context = options.context {
            body["context_json"] = .string(try JSONHelpers.encodeJSONString(context))
        }
        if let dedupeKey = options.dedupeKey, !dedupeKey.isEmpty {
            body["dedupe_key"] = .string(dedupeKey)
        }

        let (session, response) = try await http.request(
            method: "POST",
            path: "/v1/sessions",
            body: body,
            as: MintSessionResponse.self
        )
        return MintedSession(session: session, setCookie: response.headerValue("Set-Cookie"))
    }

    /// Shallow-merges server-controlled `context_json` stored on an active anonymous principal.
    ///
    /// - Parameters:
    ///   - principalId: Target anonymous principal identifier (`prn_...`).
    ///   - context: JSON context patch to merge (max 512 bytes serialized result).
    /// - Returns: Updated ``PrincipalInfo``.
    /// - Throws: ``AnonSessionError`` when the principal does not exist or context exceeds size limits.
    public func updateContext(principalId: String, context: JSONObject) async throws -> PrincipalInfo {
        let contextJson = try JSONHelpers.encodeJSONString(context)
        let (data, _) = try await http.request(
            method: "PATCH",
            path: "/v1/principals/\(principalId)/context",
            body: ["context_json": .string(contextJson)],
            as: PrincipalInfo.self
        )
        return data
    }

    /// Fetches status, merge pointer, and metadata for a principal (`GET /v1/principals/:id`).
    ///
    /// - Parameter principalId: Target principal identifier (`prn_...`).
    /// - Returns: ``PrincipalInfo`` record from AnonSession.
    /// - Throws: ``AnonSessionError`` when the principal is not found or the API fails.
    public func getPrincipal(_ principalId: String) async throws -> PrincipalInfo {
        let (data, _) = try await http.request(
            method: "GET",
            path: "/v1/principals/\(principalId)",
            as: PrincipalInfo.self
        )
        return data
    }

    /// Revokes a principal and all of its active refresh-token families (`POST /v1/principals/:id/revoke`).
    ///
    /// - Parameter principalId: Target principal identifier (`prn_...`).
    /// - Throws: ``AnonSessionError`` when revocation fails.
    public func revokePrincipal(_ principalId: String) async throws {
        try await http.sendRaw(method: "POST", path: "/v1/principals/\(principalId)/revoke")
    }

    /// Resolves a `(provider, userId)` pair to its canonical AnonSession `principal_id` (`POST /v1/principals/resolve`).
    ///
    /// - Parameters:
    ///   - provider: Auth provider slug (for example, `"workos"`, `"clerk"`, `"twitch"`).
    ///   - userId: User identifier in your auth system.
    /// - Returns: ``ResolveProviderResponse`` indicating whether a mapping exists and its canonical principal ID.
    /// - Throws: ``AnonSessionError`` on API or transport failure.
    public func resolveProviderUser(
        provider: String,
        userId: String
    ) async throws -> ResolveProviderResponse {
        let (data, _) = try await http.request(
            method: "POST",
            path: "/v1/principals/resolve",
            body: [
                "provider": .string(provider),
                "provider_user_id": .string(userId),
            ],
            as: ResolveProviderResponse.self
        )
        return data
    }

    /// Starts a Flow A redirect claim intent bound to the visitor's anonymous session family.
    ///
    /// Strictly extracts only `as_refresh` from incoming `headers` into the JSON `refresh_token` field
    /// and never forwards arbitrary application `Cookie` headers to AnonSession.
    ///
    /// - Parameters:
    ///   - headers: Optional incoming HTTP headers carrying the `as_refresh` cookie.
    ///   - options: Optional explicit refresh token override.
    /// - Returns: Created ``RedirectClaimStarted`` ticket and opaque `state`.
    /// - Throws: ``AnonSessionError`` on API or transport failure.
    public func startRedirectClaim(
        headers: [String: String]? = nil,
        options: StartRedirectClaimOptions = StartRedirectClaimOptions()
    ) async throws -> RedirectClaimStarted {
        let refreshToken = nonEmpty(options.refreshToken)
            ?? nonEmpty(AnonSessionHTTPHeaders.extractCookie(from: headers, name: "as_refresh"))
        var body: JSONObject = [:]
        if let refreshToken = refreshToken {
            body["refresh_token"] = .string(refreshToken)
        }

        let (data, _) = try await http.request(
            method: "POST",
            path: "/v1/claims/redirect",
            body: body,
            as: RedirectClaimStarted.self
        )
        return data
    }

    /// Creates a Flow D long-lived deferred claim token (`dct_...`) suitable for receipt emails or SMS links.
    ///
    /// - Parameters:
    ///   - principalId: Active anonymous principal identifier (`prn_...`).
    ///   - options: Optional custom TTL and expected-email verification guard.
    /// - Returns: Created ``DeferredClaimCreated`` ticket and one-time `deferredToken`.
    /// - Throws: ``AnonSessionError`` on API or transport failure.
    public func createDeferredClaim(
        principalId: String,
        options: CreateDeferredClaimOptions = CreateDeferredClaimOptions()
    ) async throws -> DeferredClaimCreated {
        var body: JSONObject = ["principal_id": .string(principalId)]
        if let ttl = options.ttlSeconds, ttl > 0 {
            body["ttl_seconds"] = .int(ttl)
        }
        if let expectedEmail = options.expectedEmail, !expectedEmail.isEmpty {
            body["expected_email"] = .string(expectedEmail)
        }

        let (data, _) = try await http.request(
            method: "POST",
            path: "/v1/claims/deferred",
            body: body,
            as: DeferredClaimCreated.self
        )
        return data
    }

    /// Atomically claims an anonymous principal into your authenticated user account across all four claim flows:
    /// - Pass `options.state` for Flow A (`redirect`).
    /// - Pass `options.claimCode` for Flow C (`handoff`).
    /// - Pass `options.deferredToken` for Flow D (`deferred`).
    /// - Leave all three `nil` for Flow B (`embedded`), extracting only `as_refresh` from `headers` or `options.refreshToken`.
    ///
    /// Never forwards arbitrary incoming `Cookie` headers; only `as_refresh` is extracted into JSON `refresh_token`.
    /// For deferred claims, `verified_email` is included only when ``AnonSessionPolicy/canSendVerifiedEmail(email:emailVerified:)`` holds.
    ///
    /// - Parameters:
    ///   - headers: Optional incoming HTTP headers (used solely to extract `as_refresh` on redirect/embedded flows).
    ///   - options: Authenticated user details and flow-specific claim proof.
    /// - Returns: Normalized ``ClaimResult`` including `outcome`, `principalId`, `mergedFromPrincipalId`, parsed `context`, and `clearCookieHeader`.
    /// - Throws: ``AnonSessionError`` on claim failure, or any error thrown by `onPromote` / `onMerge` hooks.
    public func claim(
        headers: [String: String]? = nil,
        options: ClaimOptions
    ) async throws -> ClaimResult {
        let refreshToken = nonEmpty(options.refreshToken)
            ?? nonEmpty(AnonSessionHTTPHeaders.extractCookie(from: headers, name: "as_refresh"))
        let providerHadExternalId = AnonSessionPolicy.isCanonicalPrincipalId(options.externalId)

        var body: JSONObject = [
            "provider": .string(options.provider),
            "provider_user_id": .string(options.userId),
            "provider_had_external_id": .bool(providerHadExternalId),
        ]

        if let state = options.state, !state.isEmpty {
            body["mode"] = .string(ClaimMode.redirect.rawValue)
            body["state"] = .string(state)
            if let refreshToken = refreshToken {
                body["refresh_token"] = .string(refreshToken)
            }
        } else if let claimCode = options.claimCode, !claimCode.isEmpty {
            body["mode"] = .string(ClaimMode.handoff.rawValue)
            body["claim_code"] = .string(claimCode)
        } else if let deferredToken = options.deferredToken, !deferredToken.isEmpty {
            body["mode"] = .string(ClaimMode.deferred.rawValue)
            body["deferred_token"] = .string(deferredToken)
            body["skip_email_check"] = .bool(options.skipEmailCheck)
            if AnonSessionPolicy.canSendVerifiedEmail(
                email: options.email,
                emailVerified: options.emailVerified
            ), let verifiedEmail = AnonSessionPolicy.extractVerifiedEmail(
                email: options.email,
                emailVerified: options.emailVerified
            ) {
                body["verified_email"] = .string(verifiedEmail)
            }
        } else {
            body["mode"] = .string(ClaimMode.embedded.rawValue)
            if let refreshToken = refreshToken {
                body["refresh_token"] = .string(refreshToken)
            }
        }

        let (outcome, response) = try await http.request(
            method: "POST",
            path: "/v1/claims/complete",
            body: body,
            as: ClaimOutcome.self
        )

        let context = JSONHelpers.parseContextJSON(outcome.contextJson)
        let cacheKey = "\(options.provider):\(options.userId)"
        resolvedLinkCache[cacheKey] = CachedProviderLink(
            principalId: outcome.principalId,
            cachedAtMs: clockMs()
        )

        if !outcome.idempotentReplay || runHooksOnReplay {
            switch outcome.outcome {
            case .promoted:
                if let onPromote = onPromote {
                    try await onPromote(
                        PromoteHookEvent(
                            principalId: outcome.principalId,
                            provider: options.provider,
                            userId: options.userId,
                            context: context,
                            shouldWriteExternalId: outcome.shouldWriteExternalId,
                            outcome: outcome
                        )
                    )
                }
            case .merged:
                if let fromId = outcome.mergedFromPrincipalId, !fromId.isEmpty, let onMerge = onMerge {
                    try await onMerge(
                        MergeHookEvent(
                            fromPrincipalId: fromId,
                            toPrincipalId: outcome.principalId,
                            provider: options.provider,
                            userId: options.userId,
                            context: context,
                            outcome: outcome
                        )
                    )
                }
            }
        }

        return ClaimResult(
            outcome: outcome.outcome,
            principalId: outcome.principalId,
            mergedFromPrincipalId: outcome.mergedFromPrincipalId,
            provider: outcome.provider,
            userId: outcome.providerUserId,
            context: context,
            shouldWriteExternalId: outcome.shouldWriteExternalId,
            idempotentReplay: outcome.idempotentReplay,
            clearCookieHeader: response.headerValue("Set-Cookie"),
            raw: outcome
        )
    }

    /// Verifies an incoming webhook request using the configured `webhookSecret` (or `options.secret`).
    ///
    /// - Parameters:
    ///   - headers: Incoming HTTP request headers.
    ///   - rawBody: Exact raw request body bytes received over the wire.
    ///   - options: Optional secret, tolerance, and clock overrides.
    /// - Returns: Verified ``AnonSessionWebhookEvent``.
    /// - Throws: ``AnonSessionError`` with `500 missing_webhook_secret`, `401 invalid_webhook_signature`, or `400`.
    public func verifyWebhook(
        headers: [String: String],
        rawBody: Data,
        options: ServerWebhookOptions = ServerWebhookOptions()
    ) throws -> AnonSessionWebhookEvent {
        let secret = try resolveWebhookSecret(override: options.secret)
        return try AnonSessionWebhook.verifyWebhookRequest(
            headers: headers,
            rawBody: rawBody,
            secret: secret,
            toleranceSec: options.toleranceSec,
            nowSec: options.nowSec
        )
    }

    /// Verifies an incoming webhook request with a UTF-8 body string.
    public func verifyWebhook(
        headers: [String: String],
        rawBody: String,
        options: ServerWebhookOptions = ServerWebhookOptions()
    ) throws -> AnonSessionWebhookEvent {
        try verifyWebhook(headers: headers, rawBody: Data(rawBody.utf8), options: options)
    }

    /// Verifies an incoming webhook request and dispatches it to typed ``WebhookHandlers``.
    ///
    /// - Parameters:
    ///   - headers: Incoming HTTP request headers.
    ///   - rawBody: Exact raw request body bytes received over the wire.
    ///   - options: Optional secret, tolerance, and clock overrides.
    ///   - handlers: Event handlers (`onPromoted`, `onMerged`, `onExpired`, `onEvent`).
    /// - Returns: Verified ``AnonSessionWebhookEvent`` after handlers complete.
    /// - Throws: ``AnonSessionError`` or any error thrown by a handler.
    @discardableResult
    public func handleWebhook(
        headers: [String: String],
        rawBody: Data,
        options: ServerWebhookOptions = ServerWebhookOptions(),
        handlers: WebhookHandlers = WebhookHandlers()
    ) async throws -> AnonSessionWebhookEvent {
        let secret = try resolveWebhookSecret(override: options.secret)
        return try await AnonSessionWebhook.handleWebhook(
            headers: headers,
            rawBody: rawBody,
            secret: secret,
            toleranceSec: options.toleranceSec,
            nowSec: options.nowSec,
            handlers: handlers
        )
    }

    /// Verifies an incoming webhook request with a UTF-8 body string and dispatches it to typed ``WebhookHandlers``.
    @discardableResult
    public func handleWebhook(
        headers: [String: String],
        rawBody: String,
        options: ServerWebhookOptions = ServerWebhookOptions(),
        handlers: WebhookHandlers = WebhookHandlers()
    ) async throws -> AnonSessionWebhookEvent {
        try await handleWebhook(
            headers: headers,
            rawBody: Data(rawBody.utf8),
            options: options,
            handlers: handlers
        )
    }

    private func resolveWebhookSecret(override: String?) throws -> String {
        if let override = override, !override.isEmpty {
            return override
        }
        if let configured = webhookSecret, !configured.isEmpty {
            return configured
        }
        throw AnonSessionError(
            status: 500,
            code: "missing_webhook_secret",
            message: "Set webhookSecret in AnonSessionServerOptions or pass options.secret"
        )
    }

    private func resolveCanonicalPrincipalId(provider: String, userId: String) async throws -> String? {
        let cacheKey = "\(provider):\(userId)"
        let hit = resolvedLinkCache[cacheKey]
        if let hit = hit, (clockMs() &- hit.cachedAtMs) < Self.linkCacheTtlMs {
            return hit.principalId
        }

        do {
            let response = try await resolveProviderUser(provider: provider, userId: userId)
            if response.found, let principalId = response.principalId, !principalId.isEmpty {
                resolvedLinkCache[cacheKey] = CachedProviderLink(
                    principalId: principalId,
                    cachedAtMs: clockMs()
                )
                return principalId
            }
            return nil
        } catch {
            if let hit = hit {
                return hit.principalId
            }
            throw error
        }
    }

    private func nonEmpty(_ value: String?) -> String? {
        guard let value = value, !value.isEmpty else { return nil }
        return value
    }
}
