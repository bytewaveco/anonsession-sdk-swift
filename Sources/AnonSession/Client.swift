import Crypto
import Foundation

/// Persistence adapter protocol used to store opaque refresh tokens when `transport == .bearer`.
public protocol TokenStorage: Sendable {
    /// Reads a stored value by key.
    ///
    /// - Parameter key: Storage key name.
    /// - Returns: Stored value, or `nil` when absent.
    func getItem(_ key: String) async -> String?

    /// Persists a string value under `key`.
    ///
    /// - Parameters:
    ///   - key: Storage key name.
    ///   - value: Value to store.
    func setItem(_ key: String, value: String) async

    /// Removes any stored value under `key`.
    ///
    /// - Parameter key: Storage key name.
    func removeItem(_ key: String) async
}

/// Actor-isolated in-memory ``TokenStorage`` implementation.
public actor MemoryTokenStorage: TokenStorage {
    private var values: [String: String] = [:]

    /// Creates an empty in-memory token store.
    public init() {}

    /// Reads a stored value by key.
    public func getItem(_ key: String) -> String? {
        values[key]
    }

    /// Persists a string value under `key`.
    public func setItem(_ key: String, value: String) {
        values[key] = value
    }

    /// Removes any stored value under `key`.
    public func removeItem(_ key: String) {
        values.removeValue(forKey: key)
    }
}

/// Configuration options for ``AnonSessionClient``.
public struct AnonSessionClientOptions: Sendable {
    /// Base URL of the AnonSession API (default: ``defaultAnonSessionBaseURL``).
    public let baseURL: String
    /// Project publishable key (`pk_...`).
    public let publishableKey: String
    /// Refresh-token transport mode (default: `.bearer`).
    public let transport: SessionTransport
    /// Persistence backend used when `transport == .bearer` (defaults to ``MemoryTokenStorage``).
    public let storage: (any TokenStorage)?
    /// Storage key name used for the opaque refresh token (default: `"anonsession.refresh_token"`).
    public let storageKey: String
    /// Refresh access tokens this many seconds before expiry (default: `45`).
    public let refreshLeewaySeconds: Int64
    /// Optional Cloudflare Turnstile token provider callback when project `abuse_mode` is `"turnstile"` or `"challenge"`.
    public let getTurnstileToken: (@Sendable () async throws -> String?)?
    /// Automatically request and solve `POST /v1/challenges/pow` on `403 pow_required` or `403 challenge_required` (default: `true`).
    public let autoPow: Bool
    /// Optional host-backend proxy URL (for example, `"https://app.example.com/api/anon/session"`) that mints sessions server-side with `sk_...`.
    public let mintEndpoint: String?
    /// Injectable HTTP transport (defaults to an isolated ``URLSessionHTTPTransport``).
    public let transportLayer: (any AnonSessionHTTPTransport)?
    /// Optional wall-clock override returning current Unix time in seconds (primarily for deterministic tests).
    public let nowSec: (@Sendable () -> Int64)?

    /// Creates an `AnonSessionClientOptions` configuration.
    public init(
        baseURL: String = defaultAnonSessionBaseURL,
        publishableKey: String,
        transport: SessionTransport = .bearer,
        storage: (any TokenStorage)? = nil,
        storageKey: String = "anonsession.refresh_token",
        refreshLeewaySeconds: Int64 = 45,
        getTurnstileToken: (@Sendable () async throws -> String?)? = nil,
        autoPow: Bool = true,
        mintEndpoint: String? = nil,
        transportLayer: (any AnonSessionHTTPTransport)? = nil,
        nowSec: (@Sendable () -> Int64)? = nil
    ) {
        self.baseURL = baseURL
        self.publishableKey = publishableKey
        self.transport = transport
        self.storage = storage
        self.storageKey = storageKey
        self.refreshLeewaySeconds = refreshLeewaySeconds
        self.getTurnstileToken = getTurnstileToken
        self.autoPow = autoPow
        self.mintEndpoint = mintEndpoint
        self.transportLayer = transportLayer
        self.nowSec = nowSec
    }
}

/// Active PKCE cross-context handoff returned by ``AnonSessionClient/startHandoff()``.
public struct ActiveHandoff: Sendable, Equatable {
    /// Handoff ticket identifier (`clm_...`).
    public let handoffId: String
    /// Human-enterable claim code (`XXXX-YYYY`) displayed or passed to the browser claim URL.
    public let claimCode: String
    /// High-entropy client-side PKCE secret kept locally for polling `/v1/claims/handoff/poll`.
    public let handoffSecret: String
    /// Handoff expiry Unix timestamp in seconds.
    public let expiresAt: Int64

    /// Creates an `ActiveHandoff`.
    public init(
        handoffId: String,
        claimCode: String,
        handoffSecret: String,
        expiresAt: Int64
    ) {
        self.handoffId = handoffId
        self.claimCode = claimCode
        self.handoffSecret = handoffSecret
        self.expiresAt = expiresAt
    }
}

/// Active anonymous session credentials returned by ``AnonSessionClient/ensureSession()``.
public struct ActiveAnonSession: Sendable, Equatable {
    /// Stable canonical principal identifier (`prn_...`).
    public let principalId: String
    /// Short-lived signed Bearer JWT.
    public let accessToken: String
    /// Access token expiry Unix timestamp in seconds.
    public let expiresAt: Int64

    /// Creates an `ActiveAnonSession`.
    public init(principalId: String, accessToken: String, expiresAt: Int64) {
        self.principalId = principalId
        self.accessToken = accessToken
        self.expiresAt = expiresAt
    }
}

/// Polling options for ``AnonSessionClient/waitForHandoff(_:options:)``.
public struct WaitForHandoffOptions: Sendable, Equatable {
    /// Polling interval in milliseconds (default: `1500`).
    public let intervalMs: UInt64

    /// Creates a `WaitForHandoffOptions` configuration.
    public init(intervalMs: UInt64 = 1_500) {
        self.intervalMs = intervalMs
    }
}

/// Actor-isolated client for iOS, macOS, tvOS, watchOS, CLI, and server-side Swift apps and agents.
///
/// Manages anonymous session minting, single-flight coalesced refresh-token rotation, generation-guarded
/// state transitions (`reset`, `revoke`, `hydrate`, `pollHandoff`), Cloudflare Turnstile / auto-PoW challenges,
/// and PKCE cross-context claim handoffs.
public actor AnonSessionClient {
    private let http: AnonHTTPClient
    private let transport: SessionTransport
    private let storage: any TokenStorage
    private let storageKey: String
    private let refreshLeewaySeconds: Int64
    private let getTurnstileToken: (@Sendable () async throws -> String?)?
    private let autoPow: Bool
    private let mintEndpoint: String?
    private let clockSec: @Sendable () -> Int64

    private var principalId: String?
    private var accessToken: String?
    private var expiresAt: Int64 = 0
    private var claimed = false
    private var claimOutcome: ClaimOutcome?
    private var generation: UInt64 = 0
    private var handoffGenerations: [String: UInt64] = [:]
    private var inflightSession: Task<ActiveAnonSession, Error>?
    private var inflightSessionSeq: UInt64 = 0
    private var refreshCookie: String?
    private var storageLocked = false
    private var storageWaiters: [CheckedContinuation<Void, Never>] = []

    /// Creates a configured `AnonSessionClient`.
    ///
    /// - Parameter options: Connection, transport, storage, Turnstile, PoW, and proxy configuration.
    public init(options: AnonSessionClientOptions) {
        self.transport = options.transport
        self.http = AnonHTTPClient(
            baseURL: options.baseURL,
            apiKey: options.publishableKey,
            transport: options.transportLayer,
            persistCookies: options.transport == .cookie
        )
        self.storage = options.storage ?? MemoryTokenStorage()
        self.storageKey = options.storageKey.isEmpty ? "anonsession.refresh_token" : options.storageKey
        self.refreshLeewaySeconds = options.refreshLeewaySeconds
        self.getTurnstileToken = options.getTurnstileToken
        self.autoPow = options.autoPow
        self.mintEndpoint = options.mintEndpoint
        self.clockSec = options.nowSec ?? { Int64(Date().timeIntervalSince1970) }
    }

    /// Returns the currently active or claimed canonical principal identifier (`prn_...`), or `nil`.
    public func getPrincipalId() -> String? {
        principalId
    }

    /// Returns `true` once this client's anonymous session has transitioned to a terminal claimed state.
    public func isClaimed() -> Bool {
        claimed
    }

    /// Returns the completed ``ClaimOutcome`` if this client's session was redeemed via handoff, otherwise `nil`.
    public func getClaimOutcome() -> ClaimOutcome? {
        claimOutcome
    }

    private func withStorageLock<T>(_ operation: () async throws -> T) async rethrows -> T {
        if storageLocked {
            await withCheckedContinuation { continuation in
                storageWaiters.append(continuation)
            }
        } else {
            storageLocked = true
        }
        defer {
            if storageWaiters.isEmpty {
                storageLocked = false
            } else {
                let next = storageWaiters.removeFirst()
                next.resume()
            }
        }
        return try await operation()
    }

    private func cookieHeaders(overrideCookie: String? = nil) -> [String: String] {
        guard transport == .cookie else {
            return [:]
        }
        let cookie = overrideCookie ?? refreshCookie
        guard let cookie = cookie, !cookie.isEmpty else {
            return [:]
        }
        return ["Cookie": "as_refresh=\(cookie)"]
    }

    private func applyRefreshCookieUpdate(
        _ update: RefreshCookieUpdate,
        principalChanged: Bool
    ) {
        switch update {
        case let .set(value):
            refreshCookie = value
        case .cleared:
            refreshCookie = nil
        case .unchanged:
            if principalChanged {
                refreshCookie = nil
            }
        }
    }

    /// Clears all local in-memory and persisted credentials (including terminal claimed state)
    /// so a fresh anonymous session may be started explicitly.
    public func reset() async {
        generation &+= 1
        handoffGenerations.removeAll()
        principalId = nil
        accessToken = nil
        expiresAt = 0
        claimed = false
        claimOutcome = nil
        inflightSession = nil
        inflightSessionSeq &+= 1
        refreshCookie = nil

        if transport == .bearer {
            await withStorageLock {
                await storage.removeItem(storageKey)
            }
        }
    }

    /// Requests a stateless SHA-256 Proof-of-Work challenge for this project (`POST /v1/challenges/pow`).
    ///
    /// - Returns: Signed challenge string, difficulty, algorithm, and expiry.
    /// - Throws: ``AnonSessionError`` when the API rejects the publishable key or origin.
    public func requestPowChallenge() async throws -> PowChallengeResponse {
        let (data, _) = try await http.request(
            method: "POST",
            path: "/v1/challenges/pow",
            as: PowChallengeResponse.self
        )
        return data
    }

    /// Hydrates the client with an externally minted or refreshed session.
    ///
    /// Always increments the session generation, clears pending handoff bindings, and detaches any
    /// in-flight acquisition. In `.bearer` mode, when `refreshToken` is `nil` or empty, any stored
    /// refresh token is removed unless the client already holds that exact same non-empty
    /// `principalId` in memory.
    ///
    /// - Parameters:
    ///   - principalId: Canonical principal identifier (`prn_...`).
    ///   - accessToken: Short-lived signed Bearer JWT.
    ///   - refreshToken: Optional rotating opaque refresh token (`asr_...`).
    ///   - expiresAt: Access token expiration Unix timestamp in seconds.
    public func hydrate(
        principalId newPrincipalId: String,
        accessToken newAccessToken: String,
        refreshToken: String?,
        expiresAt newExpiresAt: Int64
    ) async {
        let samePrincipal = !claimed
            && principalId != nil
            && !principalId!.isEmpty
            && principalId == newPrincipalId
        generation &+= 1
        let myGen = generation
        handoffGenerations.removeAll()
        inflightSession = nil
        inflightSessionSeq &+= 1
        principalId = newPrincipalId
        accessToken = newAccessToken
        expiresAt = newExpiresAt
        claimed = false
        claimOutcome = nil

        if transport == .bearer {
            if let refreshToken = refreshToken, !refreshToken.isEmpty {
                await withStorageLock {
                    if generation == myGen {
                        await storage.setItem(storageKey, value: refreshToken)
                    }
                }
            } else if !samePrincipal {
                await withStorageLock {
                    await storage.removeItem(storageKey)
                }
            }
        } else if !samePrincipal {
            refreshCookie = nil
        }
    }

    /// Hydrates the client from a ``MintSessionResponse``.
    public func hydrate(_ session: MintSessionResponse) async {
        await hydrate(
            principalId: session.principalId,
            accessToken: session.accessToken,
            refreshToken: session.refreshToken,
            expiresAt: session.expiresAt
        )
    }

    /// Hydrates the client from a ``RefreshSessionResponse``.
    public func hydrate(_ session: RefreshSessionResponse) async {
        await hydrate(
            principalId: session.principalId,
            accessToken: session.accessToken,
            refreshToken: session.refreshToken,
            expiresAt: session.expiresAt
        )
    }

    private func commitIfCurrent(
        startGen: UInt64,
        principalId newPrincipalId: String,
        accessToken newAccessToken: String,
        refreshToken: String?,
        refreshCookieUpdate: RefreshCookieUpdate,
        expiresAt newExpiresAt: Int64
    ) async throws {
        try await withStorageLock {
            if claimed {
                throw Self.claimedError()
            }
            guard generation == startGen else {
                return
            }
            let principalChanged = principalId != nil
                && !principalId!.isEmpty
                && principalId != newPrincipalId
            if principalChanged {
                generation &+= 1
                handoffGenerations.removeAll()
            }
            principalId = newPrincipalId
            accessToken = newAccessToken
            expiresAt = newExpiresAt

            if transport == .bearer {
                if let refreshToken = refreshToken, !refreshToken.isEmpty {
                    await storage.setItem(storageKey, value: refreshToken)
                } else if principalChanged {
                    await storage.removeItem(storageKey)
                }
            } else {
                applyRefreshCookieUpdate(
                    refreshCookieUpdate,
                    principalChanged: principalChanged
                )
            }
        }
    }

    private func mintFreshSession() async throws -> (
        session: MintSessionResponse,
        refreshCookieUpdate: RefreshCookieUpdate
    ) {
        if let mintEndpoint = mintEndpoint, !mintEndpoint.isEmpty {
            let (data, response) = try await http.sendExternalPost(
                urlString: mintEndpoint,
                body: ["transport": .string(transport.rawValue)],
                extraHeaders: cookieHeaders(),
                as: MintSessionResponse.self
            )
            return (data, response.refreshCookieUpdate)
        }

        let turnstileToken: String? = if let provider = getTurnstileToken {
            try await provider()
        } else {
            nil
        }

        var body: JSONObject = ["transport": .string(transport.rawValue)]
        if let token = turnstileToken, !token.isEmpty {
            body["turnstile_token"] = .string(token)
        }

        do {
            let (data, response) = try await http.request(
                method: "POST",
                path: "/v1/sessions",
                body: body,
                extraHeaders: cookieHeaders(),
                as: MintSessionResponse.self
            )
            return (data, response.refreshCookieUpdate)
        } catch let error as AnonSessionError {
            if AnonSessionPolicy.shouldRetryWithPow(
                AutoPowRetryContext(
                    autoPow: autoPow,
                    hasTurnstileToken: turnstileToken != nil && !turnstileToken!.isEmpty,
                    status: error.status,
                    errorCode: error.code
                )
            ) {
                let pow = try await requestPowChallenge()
                let nonce = try ProofOfWork.solveChallenge(pow.challenge, difficulty: pow.difficulty)
                let retryBody: JSONObject = [
                    "transport": .string(transport.rawValue),
                    "pow_challenge": .string(pow.challenge),
                    "pow_nonce": .string(nonce),
                ]
                let (retryData, retryResponse) = try await http.request(
                    method: "POST",
                    path: "/v1/sessions",
                    body: retryBody,
                    extraHeaders: cookieHeaders(),
                    as: MintSessionResponse.self
                )
                return (retryData, retryResponse.refreshCookieUpdate)
            }
            throw error
        }
    }

    /// Ensures an active anonymous session exists, coalescing concurrent calls and refreshing or minting as needed.
    ///
    /// Only falls through from refresh to mint on definitive `401` refresh-token authentication errors;
    /// transient `5xx`, `429`, and network errors are rethrown so existing visitor identities are never replaced.
    ///
    /// - Returns: Active principal identifier, Bearer access JWT, and expiry timestamp.
    /// - Throws: ``AnonSessionError`` when already claimed, refresh encounters a transient error, or minting fails.
    public func ensureSession() async throws -> ActiveAnonSession {
        if claimed {
            throw Self.claimedError()
        }

        let nowSec = clockSec()
        if !AnonSessionPolicy.shouldRefreshAccessToken(
            hasToken: accessToken != nil && principalId != nil,
            expiresAt: expiresAt,
            nowSec: nowSec,
            leewaySec: refreshLeewaySeconds
        ) {
            return ActiveAnonSession(
                principalId: principalId!,
                accessToken: accessToken!,
                expiresAt: expiresAt
            )
        }

        if let existing = inflightSession {
            return try await existing.value
        }

        let startGen = generation
        inflightSessionSeq &+= 1
        let seq = inflightSessionSeq

        let task = Task<ActiveAnonSession, Error> {
            try await self.runAcquireSession(startGen: startGen, seq: seq)
        }
        inflightSession = task
        return try await task.value
    }

    private func runAcquireSession(startGen: UInt64, seq: UInt64) async throws -> ActiveAnonSession {
        defer {
            if inflightSessionSeq == seq {
                inflightSession = nil
            }
        }
        return try await acquireSession(startGen: startGen)
    }

    private func ensureCurrentGeneration(_ startGen: UInt64) throws {
        if claimed {
            throw Self.claimedError()
        }
        guard generation == startGen else {
            throw Self.staleOperationError()
        }
    }

    private func acquireSession(startGen: UInt64) async throws -> ActiveAnonSession {
        let storedRefresh: String?
        if transport == .bearer {
            storedRefresh = try await withStorageLock {
                try ensureCurrentGeneration(startGen)
                let token = await storage.getItem(storageKey)
                try ensureCurrentGeneration(startGen)
                return token
            }
        } else {
            try ensureCurrentGeneration(startGen)
            storedRefresh = nil
        }

        if transport == .cookie || (storedRefresh != nil && !storedRefresh!.isEmpty) {
            do {
                let refreshed = try await refreshForGeneration(startGen: startGen)
                return ActiveAnonSession(
                    principalId: refreshed.principalId,
                    accessToken: refreshed.accessToken,
                    expiresAt: refreshed.expiresAt
                )
            } catch let error as AnonSessionError {
                guard AnonSessionPolicy.isDefinitiveRefreshAuthError(
                    status: error.status,
                    code: error.code
                ) else {
                    throw error
                }
                if claimed {
                    throw Self.claimedError()
                }
                guard generation == startGen else {
                    throw error
                }
                if transport == .bearer {
                    await withStorageLock {
                        if generation == startGen {
                            await storage.removeItem(storageKey)
                        }
                    }
                } else {
                    refreshCookie = nil
                }
            }
        }

        try ensureCurrentGeneration(startGen)
        let (minted, refreshCookieUpdate) = try await mintFreshSession()
        try await commitIfCurrent(
            startGen: startGen,
            principalId: minted.principalId,
            accessToken: minted.accessToken,
            refreshToken: minted.refreshToken,
            refreshCookieUpdate: refreshCookieUpdate,
            expiresAt: minted.expiresAt
        )
        return ActiveAnonSession(
            principalId: minted.principalId,
            accessToken: minted.accessToken,
            expiresAt: minted.expiresAt
        )
    }

    /// Returns a valid short-lived Bearer JWT, coalescing concurrent refresh calls into a single network request.
    ///
    /// - Returns: Signed Bearer access JWT string.
    /// - Throws: ``AnonSessionError`` when already claimed or refreshing/minting fails.
    public func getAccessToken() async throws -> String {
        try await ensureSession().accessToken
    }

    /// Rotates the opaque refresh token and updates the cached Bearer JWT.
    ///
    /// - Returns: Freshly rotated session payload from `POST /v1/sessions/refresh`.
    /// - Throws: ``AnonSessionError`` when claimed or refresh fails.
    public func refresh() async throws -> RefreshSessionResponse {
        if claimed {
            throw Self.claimedError()
        }
        let startGen = generation
        return try await refreshForGeneration(startGen: startGen)
    }

    private func refreshForGeneration(startGen: UInt64) async throws -> RefreshSessionResponse {
        let (body, headers): (JSONObject, [String: String]) = try await withStorageLock {
            try ensureCurrentGeneration(startGen)
            var body: JSONObject = ["transport": .string(transport.rawValue)]
            if transport == .bearer {
                let rt = await storage.getItem(storageKey)
                try ensureCurrentGeneration(startGen)
                if let rt = rt, !rt.isEmpty {
                    body["refresh_token"] = .string(rt)
                }
            }
            return (body, cookieHeaders())
        }

        let (data, response) = try await http.request(
            method: "POST",
            path: "/v1/sessions/refresh",
            body: body,
            extraHeaders: headers,
            as: RefreshSessionResponse.self
        )
        try await commitIfCurrent(
            startGen: startGen,
            principalId: data.principalId,
            accessToken: data.accessToken,
            refreshToken: data.refreshToken,
            refreshCookieUpdate: response.refreshCookieUpdate,
            expiresAt: data.expiresAt
        )
        return data
    }

    /// Revokes the active anonymous refresh-token family on the server and clears local session state.
    ///
    /// Local state, in-flight acquisition, handoff bindings, cookie state, and bearer storage are always
    /// cleared even if the network revocation call throws.
    public func revoke() async throws {
        let revokeCookieHeaders = cookieHeaders()

        generation &+= 1
        handoffGenerations.removeAll()
        inflightSession = nil
        inflightSessionSeq &+= 1
        principalId = nil
        accessToken = nil
        expiresAt = 0
        refreshCookie = nil

        var body: JSONObject = [:]
        if transport == .bearer {
            let rt: String? = await withStorageLock {
                let token = await storage.getItem(storageKey)
                await storage.removeItem(storageKey)
                return token
            }
            if let rt = rt, !rt.isEmpty {
                body["refresh_token"] = .string(rt)
            }
        }

        try await http.sendRaw(
            method: "POST",
            path: "/v1/sessions/revoke",
            body: body,
            extraHeaders: revokeCookieHeaders
        )
    }

    /// Starts a same-browser OAuth redirect upgrade intent bound to the current anonymous session.
    ///
    /// - Returns: Redirect claim ticket and opaque OAuth `state` parameter.
    /// - Throws: ``AnonSessionError`` when session acquisition or claim start fails.
    public func startRedirectUpgrade() async throws -> RedirectClaimStarted {
        _ = try await ensureSession()
        var body: JSONObject = [:]
        if transport == .bearer,
           let rt = await withStorageLock({ await storage.getItem(storageKey) }),
           !rt.isEmpty {
            body["refresh_token"] = .string(rt)
        }
        let (data, _) = try await http.request(
            method: "POST",
            path: "/v1/claims/redirect",
            body: body,
            extraHeaders: cookieHeaders(),
            as: RedirectClaimStarted.self
        )
        return data
    }

    /// Starts a PKCE cross-context handoff for mobile apps, extensions, CLIs, and autonomous agents.
    ///
    /// Generates a 32-byte cryptographically random PKCE secret (64-char hex) and sends its SHA-256 hex digest
    /// as `code_challenge` to `POST /v1/claims/handoff`.
    ///
    /// - Returns: ``ActiveHandoff`` containing `handoffId`, `claimCode`, local `handoffSecret`, and `expiresAt`.
    /// - Throws: ``AnonSessionError`` when session acquisition or handoff creation fails.
    public func startHandoff() async throws -> ActiveHandoff {
        _ = try await ensureSession()
        let startGen = generation
        let (secret, challengeHex) = Self.generatePKCEPair()

        var body: JSONObject = ["code_challenge": .string(challengeHex)]
        if transport == .bearer,
           let rt = await withStorageLock({ await storage.getItem(storageKey) }),
           !rt.isEmpty {
            body["refresh_token"] = .string(rt)
        }

        let (started, _) = try await http.request(
            method: "POST",
            path: "/v1/claims/handoff",
            body: body,
            extraHeaders: cookieHeaders(),
            as: HandoffClaimStarted.self
        )

        if generation == startGen {
            handoffGenerations[started.handoffId] = startGen
        }

        return ActiveHandoff(
            handoffId: started.handoffId,
            claimCode: started.claimCode,
            handoffSecret: secret,
            expiresAt: started.expiresAt
        )
    }

    /// Polls a PKCE cross-context handoff using the locally retained `handoffSecret`.
    ///
    /// When `status == .redeemed` and the handoff belongs to the current session generation, transitions
    /// the client into its terminal `claimed` state and clears anonymous credentials.
    ///
    /// - Parameter handoff: Handoff ticket and PKCE secret returned by ``startHandoff()``.
    /// - Returns: Current ``HandoffPollResponse``.
    /// - Throws: ``AnonSessionError`` when PKCE verification or polling fails.
    public func pollHandoff(_ handoff: ActiveHandoff) async throws -> HandoffPollResponse {
        let expectedGen = handoffGenerations[handoff.handoffId]

        let body: JSONObject = [
            "handoff_id": .string(handoff.handoffId),
            "handoff_secret": .string(handoff.handoffSecret),
        ]
        let (data, _) = try await http.request(
            method: "POST",
            path: "/v1/claims/handoff/poll",
            body: body,
            as: HandoffPollResponse.self
        )

        if data.status == .redeemed, let outcome = data.claim {
            if let expectedGen = expectedGen, generation == expectedGen {
                generation &+= 1
                handoffGenerations.removeAll()
                principalId = outcome.principalId
                accessToken = nil
                expiresAt = 0
                claimed = true
                claimOutcome = outcome
                inflightSession = nil
                inflightSessionSeq &+= 1
                refreshCookie = nil

                if transport == .bearer {
                    await withStorageLock {
                        await storage.removeItem(storageKey)
                    }
                }
            }
        }

        return data
    }

    /// Polls a PKCE handoff until redeemed, expired, or the enclosing Swift `Task` is canceled.
    ///
    /// - Parameters:
    ///   - handoff: Handoff ticket and PKCE secret returned by ``startHandoff()``.
    ///   - options: Polling interval options (default: `1500ms`).
    /// - Returns: The completed ``ClaimOutcome`` once redeemed, or `nil` if expired or canceled.
    /// - Throws: ``AnonSessionError`` on polling network/API errors.
    public func waitForHandoff(
        _ handoff: ActiveHandoff,
        options: WaitForHandoffOptions = WaitForHandoffOptions()
    ) async throws -> ClaimOutcome? {
        let intervalNs = max(1, options.intervalMs) * 1_000_000

        while !Task.isCancelled {
            let response = try await pollHandoff(handoff)
            switch response.status {
            case .redeemed:
                return response.claim
            case .expired:
                return nil
            case .pending:
                do {
                    try await Task.sleep(nanoseconds: intervalNs)
                } catch {
                    return nil
                }
            }
        }
        return nil
    }

    internal static func generatePKCEPair() -> (secret: String, challengeHex: String) {
        let randomKey = SymmetricKey(size: .bits256)
        let secret = randomKey.withUnsafeBytes { bytes in
            AnonSessionWebhook.hexString(bytes)
        }
        let digest = SHA256.hash(data: Data(secret.utf8))
        let challengeHex = AnonSessionWebhook.hexString(digest)
        return (secret, challengeHex)
    }

    private static func claimedError() -> AnonSessionError {
        AnonSessionError(
            status: 409,
            code: "session_already_claimed",
            message: "Anonymous session has already been claimed; authenticate with your full account provider or call reset()"
        )
    }

    private static func staleOperationError() -> AnonSessionError {
        AnonSessionError(
            status: 409,
            code: "stale_session_operation",
            message: "Session state changed while operation was in progress"
        )
    }
}
