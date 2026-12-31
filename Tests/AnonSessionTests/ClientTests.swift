import AnonSession
import Crypto
import Foundation
import XCTest

final class ClientTests: XCTestCase {
    func testSingleFlightEnsureSessionAndRefreshIdentityPreservation() async throws {
        let clock = TestClock(initialMs: 1_700_000_000_000)
        let storage = MemoryTokenStorage()
        let transport = MockHTTPTransport { request, _ in
            if request.url.path == "/v1/sessions" {
                try await Task.sleep(nanoseconds: 40_000_000)
                return MockHTTPTransport.encodableResponse(
                    value: MintSessionResponse(
                        principalId: "prn_guest_1",
                        accessToken: "jwt_1",
                        refreshToken: "asr_1",
                        expiresIn: 600,
                        expiresAt: 1_700_000_600,
                        alg: .es256
                    )
                )
            }
            if request.url.path == "/v1/sessions/refresh" {
                let body = try TestJWTBuilder.decodeRequestJSON(request)
                let rt = body["refresh_token"]?.stringValue
                if rt == "asr_1" {
                    // Simulate transient 429 rate limit
                    return MockHTTPTransport.errorResponse(
                        statusCode: 429,
                        code: "rate_limited",
                        message: "Too many requests",
                        headers: [
                            "Content-Type": "application/json",
                            "Retry-After": "12",
                            "X-Request-Id": "req_429",
                        ]
                    )
                }
                if rt == "asr_dead" {
                    return MockHTTPTransport.errorResponse(
                        statusCode: 401,
                        code: "refresh_token_revoked",
                        message: "Revoked"
                    )
                }
            }
            return MockHTTPTransport.errorResponse(statusCode: 404, code: "not_found", message: "Unknown")
        }

        let client = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                storage: storage,
                transportLayer: transport,
                nowSec: { clock.nowSec() }
            )
        )

        // Concurrent ensureSession calls must coalesce into 1 mint call
        async let s1 = client.ensureSession()
        async let s2 = client.ensureSession()
        let (r1, r2) = try await (s1, s2)
        XCTAssertEqual(r1.principalId, "prn_guest_1")
        XCTAssertEqual(r2.accessToken, "jwt_1")
        let mintCount = await transport.requestCount()
        XCTAssertEqual(mintCount, 1)
        let stored1 = await storage.getItem("anonsession.refresh_token")
        XCTAssertEqual(stored1, "asr_1")

        // Advance near expiry -> refresh returns transient 429 -> must NOT clear storage or mint replacement!
        clock.advance(ms: 580_000)
        do {
            _ = try await client.ensureSession()
            XCTFail("Expected 429 error")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.status, 429)
            XCTAssertEqual(error.code, "rate_limited")
            XCTAssertEqual(error.requestId, "req_429")
            XCTAssertEqual(error.retryAfter, 12)
        }
        let stillStored = await storage.getItem("anonsession.refresh_token")
        XCTAssertEqual(stillStored, "asr_1", "Transient 429 must preserve existing refresh token")

        // Definitive 401 refresh_token_revoked clears storage and falls back to mint
        await storage.setItem("anonsession.refresh_token", value: "asr_dead")
        let recovered = try await client.ensureSession()
        XCTAssertEqual(recovered.principalId, "prn_guest_1")
        let newStored = await storage.getItem("anonsession.refresh_token")
        XCTAssertEqual(newStored, "asr_1")
    }

    func testGenerationCounterGuardsResetRevokeHydrateAndPollHandoff() async throws {
        let clock = TestClock(initialMs: 1_700_000_000_000)
        let storage = MemoryTokenStorage()
        let transport = MockHTTPTransport { request, _ in
            switch request.url.path {
            case "/v1/sessions":
                try await Task.sleep(nanoseconds: 80_000_000)
                return MockHTTPTransport.encodableResponse(
                    value: MintSessionResponse(
                        principalId: "prn_stale_mint",
                        accessToken: "jwt_stale",
                        refreshToken: "asr_stale",
                        expiresIn: 600,
                        expiresAt: 1_700_000_600,
                        alg: .es256
                    )
                )
            case "/v1/sessions/revoke":
                return MockHTTPTransport.errorResponse(statusCode: 500, code: "server_error", message: "boom")
            case "/v1/claims/handoff":
                return MockHTTPTransport.encodableResponse(
                    value: HandoffClaimStarted(
                        handoffId: "clm_h1",
                        claimCode: "ABCD-EFGH",
                        expiresAt: 1_700_000_900
                    )
                )
            case "/v1/claims/handoff/poll":
                return MockHTTPTransport.encodableResponse(
                    value: HandoffPollResponse(
                        status: .redeemed,
                        claim: ClaimOutcome(
                            outcome: .promoted,
                            principalId: "prn_claimed",
                            provider: "workos",
                            providerUserId: "usr_1"
                        )
                    )
                )
            default:
                return MockHTTPTransport.errorResponse(statusCode: 404, code: "not_found", message: "not found")
            }
        }

        let client = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                storage: storage,
                transportLayer: transport,
                nowSec: { clock.nowSec() }
            )
        )

        // 1. reset() racing with in-flight ensureSession must prevent stale commit
        let mintTask = Task { try await client.ensureSession() }
        try await Task.sleep(nanoseconds: 20_000_000)
        await client.reset()
        _ = try await mintTask.value
        let principalAfterReset = await client.getPrincipalId()
        XCTAssertNil(principalAfterReset)
        let storageAfterReset = await storage.getItem("anonsession.refresh_token")
        XCTAssertNil(storageAfterReset)

        // 2. hydrate() switching principals without refreshToken clears old principal's refresh token
        await client.hydrate(
            principalId: "prn_A",
            accessToken: "jwt_A",
            refreshToken: "asr_A",
            expiresAt: 1_700_000_600
        )
        let storedA = await storage.getItem("anonsession.refresh_token")
        XCTAssertEqual(storedA, "asr_A")

        await client.hydrate(
            principalId: "prn_B",
            accessToken: "jwt_B",
            refreshToken: nil,
            expiresAt: 1_700_000_600
        )
        let storedAfterSwitch = await storage.getItem("anonsession.refresh_token")
        XCTAssertNil(storedAfterSwitch, "Hydrating a different principal without refresh token must clear old refresh token")

        // 3. Stale handoff polled after reset() must NOT mark client claimed
        let handoff = try await client.startHandoff()
        await client.reset()
        let pollRes = try await client.pollHandoff(handoff)
        XCTAssertEqual(pollRes.status, .redeemed)
        let claimedAfterReset = await client.isClaimed()
        XCTAssertFalse(claimedAfterReset, "Stale handoff from previous generation must not mark reset client claimed")

        // 4. revoke() clears local credentials even if server returns 500
        await client.hydrate(
            principalId: "prn_C",
            accessToken: "jwt_C",
            refreshToken: "asr_C",
            expiresAt: 1_700_000_600
        )
        do {
            try await client.revoke()
            XCTFail("Expected 500 from revoke")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.status, 500)
        }
        let principalAfterRevoke = await client.getPrincipalId()
        XCTAssertNil(principalAfterRevoke)
        let storageAfterRevoke = await storage.getItem("anonsession.refresh_token")
        XCTAssertNil(storageAfterRevoke)
    }

    func testPKCEHandoffAndTerminalClaimedState() async throws {
        let clock = TestClock(initialMs: 1_700_000_000_000)
        let storage = MemoryTokenStorage()
        let transport = MockHTTPTransport { request, _ in
            switch request.url.path {
            case "/v1/sessions":
                return MockHTTPTransport.encodableResponse(
                    value: MintSessionResponse(
                        principalId: "prn_guest",
                        accessToken: "jwt_guest",
                        refreshToken: "asr_guest",
                        expiresIn: 600,
                        expiresAt: 1_700_000_600,
                        alg: .es256
                    )
                )
            case "/v1/claims/handoff":
                return MockHTTPTransport.encodableResponse(
                    value: HandoffClaimStarted(
                        handoffId: "clm_pkce_1",
                        claimCode: "WXYZ-1234",
                        expiresAt: 1_700_000_900
                    )
                )
            case "/v1/claims/handoff/poll":
                return MockHTTPTransport.encodableResponse(
                    value: HandoffPollResponse(
                        status: .redeemed,
                        claim: ClaimOutcome(
                            outcome: .merged,
                            principalId: "prn_existing",
                            mergedFromPrincipalId: "prn_guest",
                            provider: "clerk",
                            providerUserId: "user_42"
                        )
                    )
                )
            default:
                return MockHTTPTransport.errorResponse(statusCode: 404, code: "not_found", message: "not found")
            }
        }

        let client = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                storage: storage,
                transportLayer: transport,
                nowSec: { clock.nowSec() }
            )
        )

        let handoff = try await client.startHandoff()
        XCTAssertEqual(handoff.handoffId, "clm_pkce_1")
        XCTAssertEqual(handoff.claimCode, "WXYZ-1234")
        XCTAssertEqual(handoff.handoffSecret.count, 64)

        // Verify SHA-256 hex PKCE code_challenge was sent
        let requests = await transport.recordedRequests()
        let handoffBody = try TestJWTBuilder.decodeRequestJSON(requests[1])
        let expectedChallenge = SHA256.hash(data: Data(handoff.handoffSecret.utf8))
            .map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(handoffBody["code_challenge"]?.stringValue, expectedChallenge)
        XCTAssertEqual(handoffBody["refresh_token"]?.stringValue, "asr_guest")

        // Poll transitions to terminal claimed state
        let poll = try await client.pollHandoff(handoff)
        XCTAssertEqual(poll.status, .redeemed)
        let isClaimed = await client.isClaimed()
        XCTAssertTrue(isClaimed)
        let claimedPrincipal = await client.getPrincipalId()
        XCTAssertEqual(claimedPrincipal, "prn_existing")
        let outcome = await client.getClaimOutcome()
        XCTAssertEqual(outcome?.mergedFromPrincipalId, "prn_guest")
        let clearedRefresh = await storage.getItem("anonsession.refresh_token")
        XCTAssertNil(clearedRefresh)

        // Subsequent ensureSession throws 409 session_already_claimed
        do {
            _ = try await client.ensureSession()
            XCTFail("Expected 409 session_already_claimed")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.status, 409)
            XCTAssertEqual(error.code, "session_already_claimed")
        }
    }

    func testWaitForHandoffPollingAndRedirectUpgrade() async throws {
        let pollCounter = PollCounter()
        let transport = MockHTTPTransport { request, _ in
            switch request.url.path {
            case "/v1/sessions":
                return MockHTTPTransport.encodableResponse(
                    value: MintSessionResponse(
                        principalId: "prn_wait",
                        accessToken: "jwt_wait",
                        refreshToken: "asr_wait",
                        expiresIn: 600,
                        expiresAt: 1_900_000_000,
                        alg: .es256
                    )
                )
            case "/v1/claims/redirect":
                let body = try TestJWTBuilder.decodeRequestJSON(request)
                XCTAssertEqual(body["refresh_token"]?.stringValue, "asr_wait")
                return MockHTTPTransport.encodableResponse(
                    value: RedirectClaimStarted(ticketId: "clm_redir", state: "st_redir", expiresAt: 1_900_000_000)
                )
            case "/v1/claims/handoff":
                return MockHTTPTransport.encodableResponse(
                    value: HandoffClaimStarted(handoffId: "clm_w1", claimCode: "POLL-0001", expiresAt: 1_900_000_000)
                )
            case "/v1/claims/handoff/poll":
                let count = await pollCounter.increment()
                if count < 2 {
                    return MockHTTPTransport.encodableResponse(
                        value: HandoffPollResponse(status: .pending, claim: nil)
                    )
                }
                return MockHTTPTransport.encodableResponse(
                    value: HandoffPollResponse(
                        status: .redeemed,
                        claim: ClaimOutcome(
                            outcome: .promoted,
                            principalId: "prn_wait",
                            provider: "workos",
                            providerUserId: "usr_wait"
                        )
                    )
                )
            default:
                return MockHTTPTransport.errorResponse(statusCode: 404, code: "not_found", message: "not found")
            }
        }

        let client = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                transportLayer: transport
            )
        )

        let redirect = try await client.startRedirectUpgrade()
        XCTAssertEqual(redirect.state, "st_redir")

        let handoff = try await client.startHandoff()
        let outcome = try await client.waitForHandoff(handoff, options: WaitForHandoffOptions(intervalMs: 10))
        XCTAssertEqual(outcome?.principalId, "prn_wait")
        let claimed = await client.isClaimed()
        XCTAssertTrue(claimed)
    }

    func testAutoPowTurnstileAndMintEndpoint() async throws {
        // 1. autoPow solves challenge automatically on 403 pow_required
        let powTransport = MockHTTPTransport { request, _ in
            if request.url.path == "/v1/sessions" {
                let body = try TestJWTBuilder.decodeRequestJSON(request)
                if let challenge = body["pow_challenge"]?.stringValue,
                   let nonce = body["pow_nonce"]?.stringValue {
                    let digest = SHA256.hash(data: Data("\(challenge):\(nonce)".utf8))
                    XCTAssertGreaterThanOrEqual(ProofOfWork.countLeadingZeroBits(digest), 8)
                    return MockHTTPTransport.encodableResponse(
                        value: MintSessionResponse(
                            principalId: "prn_pow",
                            accessToken: "jwt_pow",
                            refreshToken: "asr_pow",
                            expiresIn: 600,
                            expiresAt: 1_900_000_000,
                            alg: .es256
                        )
                    )
                }
                return MockHTTPTransport.errorResponse(statusCode: 403, code: "pow_required", message: "PoW required")
            }
            if request.url.path == "/v1/challenges/pow" {
                return MockHTTPTransport.encodableResponse(
                    value: PowChallengeResponse(
                        challenge: "chal_auto_1",
                        difficulty: 8,
                        algorithm: "sha256-leading-zero-bits",
                        expiresAt: 1_900_000_000
                    )
                )
            }
            return MockHTTPTransport.errorResponse(statusCode: 404, code: "not_found", message: "not found")
        }

        let powClient = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                autoPow: true,
                transportLayer: powTransport
            )
        )
        let powSession = try await powClient.ensureSession()
        XCTAssertEqual(powSession.principalId, "prn_pow")

        // 2. Turnstile token sent on mint
        let tsTransport = MockHTTPTransport { request, _ in
            let body = try TestJWTBuilder.decodeRequestJSON(request)
            XCTAssertEqual(body["turnstile_token"]?.stringValue, "cf_ts_tok")
            return MockHTTPTransport.encodableResponse(
                value: MintSessionResponse(
                    principalId: "prn_ts",
                    accessToken: "jwt_ts",
                    refreshToken: "asr_ts",
                    expiresIn: 600,
                    expiresAt: 1_900_000_000,
                    alg: .es256
                )
            )
        }
        let tsClient = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                getTurnstileToken: { "cf_ts_tok" },
                transportLayer: tsTransport
            )
        )
        let tsSession = try await tsClient.ensureSession()
        XCTAssertEqual(tsSession.principalId, "prn_ts")

        // 3. mintEndpoint proxy
        let proxyTransport = MockHTTPTransport { request, _ in
            XCTAssertEqual(request.url.absoluteString, "https://app.example.com/api/anon/session")
            XCTAssertNil(request.headerValue("Authorization"))
            return MockHTTPTransport.encodableResponse(
                value: MintSessionResponse(
                    principalId: "prn_proxy",
                    accessToken: "jwt_proxy",
                    refreshToken: "asr_proxy",
                    expiresIn: 600,
                    expiresAt: 1_900_000_000,
                    alg: .es256
                )
            )
        }
        let proxyClient = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                mintEndpoint: "https://app.example.com/api/anon/session",
                transportLayer: proxyTransport
            )
        )
        let proxySession = try await proxyClient.ensureSession()
        XCTAssertEqual(proxySession.principalId, "prn_proxy")
    }

    func testCookieTransportPersistenceAndIsolation() async throws {
        let clock = TestClock(initialMs: 1_700_000_000_000)
        let sharedTransport = MockHTTPTransport { request, _ in
            if request.url.path == "/v1/sessions/refresh" {
                let cookie = AnonSessionHTTPHeaders.extractCookie(from: request.headers, name: "as_refresh")
                guard let cookie = cookie else {
                    return MockHTTPTransport.errorResponse(
                        statusCode: 401,
                        code: "missing_refresh_token",
                        message: "No cookie"
                    )
                }
                return MockHTTPTransport.encodableResponse(
                    setCookieHeaders: ["as_refresh=\(cookie)_rot; HttpOnly; Path=/; SameSite=Lax"],
                    value: RefreshSessionResponse(
                        principalId: "prn_for_\(cookie)",
                        accessToken: "jwt_for_\(cookie)",
                        refreshToken: nil,
                        expiresIn: 600,
                        expiresAt: 1_700_000_600,
                        alg: .es256
                    )
                )
            }
            if request.url.path == "/v1/sessions" {
                let id = UUID().uuidString.prefix(8)
                return MockHTTPTransport.encodableResponse(
                    setCookieHeaders: ["as_refresh=asr_\(id); HttpOnly; Path=/; SameSite=Lax"],
                    value: MintSessionResponse(
                        principalId: "prn_\(id)",
                        accessToken: "jwt_\(id)",
                        refreshToken: nil,
                        expiresIn: 600,
                        expiresAt: 1_700_000_600,
                        alg: .es256
                    )
                )
            }
            return MockHTTPTransport.errorResponse(statusCode: 404, code: "not_found", message: "not found")
        }

        let cookieClientA = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                transport: .cookie,
                transportLayer: sharedTransport,
                nowSec: { clock.nowSec() }
            )
        )
        let cookieClientB = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                transport: .cookie,
                transportLayer: sharedTransport,
                nowSec: { clock.nowSec() }
            )
        )

        let sessionA = try await cookieClientA.ensureSession()
        let sessionB = try await cookieClientB.ensureSession()
        XCTAssertNotEqual(sessionA.principalId, sessionB.principalId)

        // Refresh client A: must replay ONLY client A's persisted as_refresh cookie
        let refreshedA = try await cookieClientA.refresh()
        XCTAssertTrue(refreshedA.principalId.hasPrefix("prn_for_asr_"))

        // Bearer client must NEVER persist or replay Set-Cookie headers
        let bearerClient = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                transport: .bearer,
                transportLayer: sharedTransport,
                nowSec: { clock.nowSec() }
            )
        )
        _ = try await bearerClient.ensureSession()
        let recorded = await sharedTransport.recordedRequests()
        let bearerMintReq = try XCTUnwrap(recorded.last)
        XCTAssertNil(bearerMintReq.headerValue("Cookie"))
        XCTAssertFalse(bearerMintReq.includeCookies)
    }

    func testColdHydrateClearsPriorPersistedRefreshToken() async throws {
        let storage = MemoryTokenStorage()
        await storage.setItem("anonsession.refresh_token", value: "asr_previous_launch")

        let client = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                storage: storage
            )
        )

        // Cold hydrate (no principalId in memory) without refreshToken MUST remove prior persisted token
        await client.hydrate(
            principalId: "prn_cold_new",
            accessToken: "jwt_cold_new",
            refreshToken: nil,
            expiresAt: 1_900_000_000
        )
        let afterColdHydrate = await storage.getItem("anonsession.refresh_token")
        XCTAssertNil(afterColdHydrate, "Cold hydrate without refreshToken must clear stale persisted bearer token")

        // Warm hydrate with refreshToken stores it; subsequent same-principal hydrate without refreshToken keeps it
        await client.hydrate(
            principalId: "prn_cold_new",
            accessToken: "jwt_same_1",
            refreshToken: "asr_same_1",
            expiresAt: 1_900_000_000
        )
        await client.hydrate(
            principalId: "prn_cold_new",
            accessToken: "jwt_same_2",
            refreshToken: nil,
            expiresAt: 1_900_000_600
        )
        let keptSamePrincipal = await storage.getItem("anonsession.refresh_token")
        XCTAssertEqual(keptSamePrincipal, "asr_same_1", "Warm hydrate for exact same principal must keep refresh token")
    }

    func testCookieModeResetStaleMintCookieRaceAndMintEndpointCookieCapture() async throws {
        let clock = TestClock(initialMs: 1_700_000_000_000)
        let mintGate = AsyncGate()
        let seenCookies = CookieLog()

        let transport = MockHTTPTransport { request, _ in
            await seenCookies.record(path: request.url.path, cookie: request.headerValue("Cookie"))

            if request.url.absoluteString == "https://app.example.com/api/anon/mint" {
                return MockHTTPTransport.encodableResponse(
                    setCookieHeaders: [
                        "unrelated_session=ignore_me; Path=/",
                        "as_refresh=cookie_from_proxy; HttpOnly; Path=/",
                        "theme=dark; Path=/",
                    ],
                    value: MintSessionResponse(
                        principalId: "prn_proxy_cookie",
                        accessToken: "jwt_proxy_1",
                        refreshToken: nil,
                        expiresIn: 600,
                        expiresAt: 1_700_000_600,
                        alg: .es256
                    )
                )
            }

            if request.url.path == "/v1/sessions/refresh" {
                let cookie = AnonSessionHTTPHeaders.extractCookie(from: request.headers, name: "as_refresh")
                guard let cookie = cookie else {
                    return MockHTTPTransport.errorResponse(
                        statusCode: 401,
                        code: "missing_refresh_token",
                        message: "No cookie"
                    )
                }
                return MockHTTPTransport.encodableResponse(
                    setCookieHeaders: ["as_refresh=\(cookie)_rot; HttpOnly; Path=/"],
                    value: RefreshSessionResponse(
                        principalId: "prn_refreshed_\(cookie)",
                        accessToken: "jwt_refreshed",
                        refreshToken: nil,
                        expiresIn: 600,
                        expiresAt: 1_700_000_900,
                        alg: .es256
                    )
                )
            }

            if request.url.path == "/v1/sessions" {
                await mintGate.wait()
                return MockHTTPTransport.encodableResponse(
                    setCookieHeaders: [
                        "other=should_ignore; Path=/",
                        "as_refresh=cookie_stale_race; HttpOnly; Path=/",
                    ],
                    value: MintSessionResponse(
                        principalId: "prn_stale_cookie",
                        accessToken: "jwt_stale_cookie",
                        refreshToken: nil,
                        expiresIn: 600,
                        expiresAt: 1_700_000_600,
                        alg: .es256
                    )
                )
            }

            return MockHTTPTransport.errorResponse(statusCode: 404, code: "not_found", message: "not found")
        }

        // 1. Stale in-flight mint Set-Cookie racing with reset() must NOT persist stale cookie!
        let racingClient = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                transport: .cookie,
                transportLayer: transport,
                nowSec: { clock.nowSec() }
            )
        )
        let racingTask = Task { try await racingClient.ensureSession() }
        try await Task.sleep(nanoseconds: 25_000_000)
        await racingClient.reset()
        await mintGate.open()
        _ = try await racingTask.value

        let principalAfterReset = await racingClient.getPrincipalId()
        XCTAssertNil(principalAfterReset)

        // Refresh after reset MUST NOT send stale cookie_stale_race!
        do {
            _ = try await racingClient.refresh()
            XCTFail("Expected 401 missing_refresh_token after reset cleared cookie state")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.status, 401)
            XCTAssertEqual(error.code, "missing_refresh_token")
        }

        // 2. mintEndpoint captures ONLY as_refresh cookie, replays it on refresh, and clears on reset()
        let proxyClient = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                transport: .cookie,
                mintEndpoint: "https://app.example.com/api/anon/mint",
                transportLayer: transport,
                nowSec: { clock.nowSec() }
            )
        )
        let minted = try await proxyClient.ensureSession()
        XCTAssertEqual(minted.principalId, "prn_proxy_cookie")

        let refreshed = try await proxyClient.refresh()
        XCTAssertEqual(refreshed.principalId, "prn_refreshed_cookie_from_proxy")

        // Verify ONLY as_refresh was sent (no unrelated_session or theme)
        let lastRefreshCookie = await seenCookies.lastCookie(for: "/v1/sessions/refresh")
        XCTAssertEqual(lastRefreshCookie, "as_refresh=cookie_from_proxy")

        // reset() clears cookie state so subsequent refresh sends no cookie
        await proxyClient.reset()
        do {
            _ = try await proxyClient.refresh()
            XCTFail("Expected 401 missing_refresh_token after reset")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.status, 401)
        }
    }

    func testSerializedStorageWritesCannotRaceOutOfOrderWithReset() async throws {
        let storage = GatedTokenStorage()
        let clock = TestClock(initialMs: 1_700_000_000_000)

        let transport = MockHTTPTransport { _, _ in
            MockHTTPTransport.encodableResponse(
                value: MintSessionResponse(
                    principalId: "prn_slow_write",
                    accessToken: "jwt_slow_write",
                    refreshToken: "asr_slow_write",
                    expiresIn: 600,
                    expiresAt: 1_700_000_600,
                    alg: .es256
                )
            )
        }

        let client = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                storage: storage,
                transportLayer: transport,
                nowSec: { clock.nowSec() }
            )
        )

        await storage.pauseNextSetItem()
        let ensureTask = Task { try await client.ensureSession() }

        // Wait until commitIfCurrent is suspended inside storage.setItem
        await storage.waitUntilSetItemEntered()

        // Fire reset() while storage.setItem is blocked
        let resetTask = Task { await client.reset() }
        try await Task.sleep(nanoseconds: 20_000_000)

        // Release blocked setItem; serialized lock must run reset()'s removeItem AFTER setItem!
        await storage.resumeSetItem()
        _ = try await ensureTask.value
        await resetTask.value

        let finalPrincipal = await client.getPrincipalId()
        XCTAssertNil(finalPrincipal)
        let finalToken = await storage.getItem("anonsession.refresh_token")
        XCTAssertNil(finalToken, "Stale storage.setItem must not survive serialized reset()")
    }

    func testInitialHydrateInvalidatesPendingInflightMint() async throws {
        let clock = TestClock(initialMs: 1_700_000_000_000)
        let storage = MemoryTokenStorage()
        let mintGate = AsyncGate()

        let transport = MockHTTPTransport { _, _ in
            await mintGate.wait()
            return MockHTTPTransport.encodableResponse(
                value: MintSessionResponse(
                    principalId: "prn_stale_initial_mint",
                    accessToken: "jwt_stale",
                    refreshToken: "asr_stale",
                    expiresIn: 600,
                    expiresAt: 1_700_000_600,
                    alg: .es256
                )
            )
        }

        // Cold client (principalId == nil) starts ensureSession()
        let client = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                storage: storage,
                transportLayer: transport,
                nowSec: { clock.nowSec() }
            )
        )
        let inflightMint = Task { try await client.ensureSession() }
        try await Task.sleep(nanoseconds: 25_000_000)

        // Initial hydrate while client had principalId == nil MUST bump generation & detach inflight
        await client.hydrate(
            principalId: "prn_hydrated_first",
            accessToken: "jwt_hydrated_first",
            refreshToken: "asr_hydrated_first",
            expiresAt: 1_700_000_900
        )

        await mintGate.open()
        _ = try await inflightMint.value

        let currentPrincipal = await client.getPrincipalId()
        XCTAssertEqual(currentPrincipal, "prn_hydrated_first")
        let currentToken = await storage.getItem("anonsession.refresh_token")
        XCTAssertEqual(currentToken, "asr_hydrated_first")
    }

    func testPostRevokeDoesNotJoinRevokedInflightSession() async throws {
        let clock = TestClock(initialMs: 1_700_000_000_000)
        let storage = MemoryTokenStorage()
        let firstMintGate = AsyncGate()
        let mintCounter = PollCounter()

        let transport = MockHTTPTransport { request, _ in
            if request.url.path == "/v1/sessions/revoke" {
                return AnonSessionHTTPResponse(statusCode: 200, body: Data("{}".utf8))
            }
            if request.url.path == "/v1/sessions" {
                let n = await mintCounter.increment()
                if n == 1 {
                    await firstMintGate.wait()
                    return MockHTTPTransport.encodableResponse(
                        value: MintSessionResponse(
                            principalId: "prn_revoked_flight",
                            accessToken: "jwt_revoked_flight",
                            refreshToken: "asr_revoked_flight",
                            expiresIn: 600,
                            expiresAt: 1_700_000_600,
                            alg: .es256
                        )
                    )
                }
                return MockHTTPTransport.encodableResponse(
                    value: MintSessionResponse(
                        principalId: "prn_post_revoke_fresh",
                        accessToken: "jwt_post_revoke_fresh",
                        refreshToken: "asr_post_revoke_fresh",
                        expiresIn: 600,
                        expiresAt: 1_700_000_900,
                        alg: .es256
                    )
                )
            }
            return MockHTTPTransport.errorResponse(statusCode: 404, code: "not_found", message: "not found")
        }

        let client = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                storage: storage,
                transportLayer: transport,
                nowSec: { clock.nowSec() }
            )
        )

        let oldFlight = Task { try await client.ensureSession() }
        try await Task.sleep(nanoseconds: 25_000_000)

        try await client.revoke()

        // Calling ensureSession() after revoke() must NOT join oldFlight!
        let freshSession = try await client.ensureSession()
        XCTAssertEqual(freshSession.principalId, "prn_post_revoke_fresh")

        await firstMintGate.open()
        _ = try await oldFlight.value

        let currentPrincipal = await client.getPrincipalId()
        XCTAssertEqual(currentPrincipal, "prn_post_revoke_fresh")
        let storedToken = await storage.getItem("anonsession.refresh_token")
        XCTAssertEqual(storedToken, "asr_post_revoke_fresh")
    }

    func testPrincipalChangeDuringFallbackMintInvalidatesOldHandoff() async throws {
        let clock = TestClock(initialMs: 1_700_000_000_000)
        let storage = MemoryTokenStorage()
        let mintCounter = PollCounter()

        let transport = MockHTTPTransport { request, _ in
            switch request.url.path {
            case "/v1/sessions":
                let n = await mintCounter.increment()
                if n == 1 {
                    return MockHTTPTransport.encodableResponse(
                        value: MintSessionResponse(
                            principalId: "prn_A",
                            accessToken: "jwt_A",
                            refreshToken: "asr_A",
                            expiresIn: 600,
                            expiresAt: 1_700_000_600,
                            alg: .es256
                        )
                    )
                }
                return MockHTTPTransport.encodableResponse(
                    value: MintSessionResponse(
                        principalId: "prn_B",
                        accessToken: "jwt_B",
                        refreshToken: "asr_B",
                        expiresIn: 600,
                        expiresAt: 1_700_001_600,
                        alg: .es256
                    )
                )
            case "/v1/sessions/refresh":
                return MockHTTPTransport.errorResponse(
                    statusCode: 401,
                    code: "refresh_token_revoked",
                    message: "Revoked"
                )
            case "/v1/claims/handoff":
                return MockHTTPTransport.encodableResponse(
                    value: HandoffClaimStarted(
                        handoffId: "clm_for_A",
                        claimCode: "AAAA-1111",
                        expiresAt: 1_700_001_000
                    )
                )
            case "/v1/claims/handoff/poll":
                return MockHTTPTransport.encodableResponse(
                    value: HandoffPollResponse(
                        status: .redeemed,
                        claim: ClaimOutcome(
                            outcome: .promoted,
                            principalId: "prn_A",
                            provider: "workos",
                            providerUserId: "usr_A"
                        )
                    )
                )
            default:
                return MockHTTPTransport.errorResponse(statusCode: 404, code: "not_found", message: "not found")
            }
        }

        let client = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                storage: storage,
                transportLayer: transport,
                nowSec: { clock.nowSec() }
            )
        )

        // Start handoff bound to principal A
        let handoffA = try await client.startHandoff()
        let principalBefore = await client.getPrincipalId()
        XCTAssertEqual(principalBefore, "prn_A")

        // Advance past expiry; refresh fails with 401 -> fallback mints principal B
        clock.advance(ms: 700_000)
        let sessionB = try await client.ensureSession()
        XCTAssertEqual(sessionB.principalId, "prn_B")

        // Polling principal A's old handoff MUST NOT claim principal B!
        let pollRes = try await client.pollHandoff(handoffA)
        XCTAssertEqual(pollRes.status, .redeemed)
        let isClaimed = await client.isClaimed()
        XCTAssertFalse(isClaimed, "Principal A's handoff must not claim newly minted Principal B")
        let principalAfter = await client.getPrincipalId()
        XCTAssertEqual(principalAfter, "prn_B")
        let storedToken = await storage.getItem("anonsession.refresh_token")
        XCTAssertEqual(storedToken, "asr_B")
    }

    func testDelayedRevokeDoesNotClearNewerSession() async throws {
        let clock = TestClock(initialMs: 1_700_000_000_000)
        let storage = MemoryTokenStorage()
        let revokeEntered = AsyncGate()
        let revokeGate = AsyncGate()
        let mintCounter = PollCounter()

        let transport = MockHTTPTransport { request, _ in
            if request.url.path == "/v1/sessions/revoke" {
                let body = try TestJWTBuilder.decodeRequestJSON(request)
                XCTAssertEqual(body["refresh_token"]?.stringValue, "asr_old")
                await revokeEntered.open()
                await revokeGate.wait()
                return AnonSessionHTTPResponse(statusCode: 200, body: Data("{}".utf8))
            }
            if request.url.path == "/v1/sessions" {
                _ = await mintCounter.increment()
                return MockHTTPTransport.encodableResponse(
                    value: MintSessionResponse(
                        principalId: "prn_new",
                        accessToken: "jwt_new",
                        refreshToken: "asr_new",
                        expiresIn: 600,
                        expiresAt: 1_700_001_600,
                        alg: .es256
                    )
                )
            }
            return MockHTTPTransport.errorResponse(statusCode: 404, code: "not_found", message: "not found")
        }

        let client = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                storage: storage,
                transportLayer: transport,
                nowSec: { clock.nowSec() }
            )
        )

        await client.hydrate(
            principalId: "prn_old",
            accessToken: "jwt_old",
            refreshToken: "asr_old",
            expiresAt: 1_700_000_600
        )

        let revokeTask = Task { try await client.revoke() }
        await revokeEntered.wait()

        // Mint a newer session while POST /v1/sessions/revoke is still in flight
        let minted = try await client.ensureSession()
        XCTAssertEqual(minted.principalId, "prn_new")

        await revokeGate.open()
        try await revokeTask.value

        let principalAfter = await client.getPrincipalId()
        XCTAssertEqual(principalAfter, "prn_new")
        let storedAfter = await storage.getItem("anonsession.refresh_token")
        XCTAssertEqual(storedAfter, "asr_new")
        let cached = try await client.ensureSession()
        XCTAssertEqual(cached.principalId, "prn_new")
        XCTAssertEqual(cached.accessToken, "jwt_new")
        let mints = await mintCounter.value()
        XCTAssertEqual(mints, 1)
    }

    func testStaleEnsureSessionDoesNotSendNewSessionRefreshToken() async throws {
        let clock = TestClock(initialMs: 1_700_000_000_000)
        let storage = GatedTokenStorage()
        await storage.setItem("anonsession.refresh_token", value: "asr_old")
        let refreshCounter = PollCounter()
        let mintCounter = PollCounter()

        let transport = MockHTTPTransport { request, _ in
            if request.url.path == "/v1/sessions/refresh" {
                _ = await refreshCounter.increment()
                return MockHTTPTransport.encodableResponse(
                    value: RefreshSessionResponse(
                        principalId: "prn_unexpected",
                        accessToken: "jwt_unexpected",
                        refreshToken: "asr_unexpected",
                        expiresIn: 600,
                        expiresAt: 1_700_000_600,
                        alg: .es256
                    )
                )
            }
            if request.url.path == "/v1/sessions" {
                _ = await mintCounter.increment()
            }
            return MockHTTPTransport.errorResponse(statusCode: 404, code: "not_found", message: "not found")
        }

        let client = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                storage: storage,
                transportLayer: transport,
                nowSec: { clock.nowSec() }
            )
        )

        // 1. Stale ensureSession whose generation advances during storage.getItem
        await storage.pauseNextGetItem()
        let staleEnsure = Task { try await client.ensureSession() }
        await storage.waitUntilGetItemEntered()

        let hydrateTask = Task {
            await client.hydrate(
                principalId: "prn_new",
                accessToken: "jwt_new",
                refreshToken: "asr_new",
                expiresAt: 1_700_001_600
            )
        }
        while await client.getPrincipalId() != "prn_new" {
            await Task.yield()
        }

        await storage.resumeGetItem()
        do {
            _ = try await staleEnsure.value
            XCTFail("Expected 409 stale_session_operation")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.status, 409)
            XCTAssertEqual(error.code, "stale_session_operation")
        }
        await hydrateTask.value

        let refreshCallsAfterEnsure = await refreshCounter.value()
        XCTAssertEqual(refreshCallsAfterEnsure, 0)
        let mintCallsAfterEnsure = await mintCounter.value()
        XCTAssertEqual(mintCallsAfterEnsure, 0)
        let storedNew = await storage.getItem("anonsession.refresh_token")
        XCTAssertEqual(storedNew, "asr_new")

        // 2. Direct refresh() whose generation advances during storage.getItem
        await storage.pauseNextGetItem()
        let staleRefresh = Task { try await client.refresh() }
        await storage.waitUntilGetItemEntered()

        let hydrate2Task = Task {
            await client.hydrate(
                principalId: "prn_newer",
                accessToken: "jwt_newer",
                refreshToken: "asr_newer",
                expiresAt: 1_700_002_600
            )
        }
        while await client.getPrincipalId() != "prn_newer" {
            await Task.yield()
        }

        await storage.resumeGetItem()
        do {
            _ = try await staleRefresh.value
            XCTFail("Expected 409 stale_session_operation")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.status, 409)
            XCTAssertEqual(error.code, "stale_session_operation")
        }
        await hydrate2Task.value

        let totalRefreshCalls = await refreshCounter.value()
        XCTAssertEqual(totalRefreshCalls, 0)
        let principalFinal = await client.getPrincipalId()
        XCTAssertEqual(principalFinal, "prn_newer")
        let storedFinal = await storage.getItem("anonsession.refresh_token")
        XCTAssertEqual(storedFinal, "asr_newer")
    }

    func testRevokeQueuedBehindSlowStorageWriteInterleavedWithHydrateBearerMode() async throws {
        let clock = TestClock(initialMs: 1_700_000_000_000)
        let storage = GatedTokenStorage()
        let revokedTokens = CookieLog()

        let transport = MockHTTPTransport { request, _ in
            if request.url.path == "/v1/sessions/revoke" {
                let body = try TestJWTBuilder.decodeRequestJSON(request)
                await revokedTokens.record(path: request.url.path, cookie: body["refresh_token"]?.stringValue)
                return AnonSessionHTTPResponse(statusCode: 200, body: Data("{}".utf8))
            }
            return MockHTTPTransport.errorResponse(statusCode: 404, code: "not_found", message: "not found")
        }

        let client = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                storage: storage,
                transportLayer: transport,
                nowSec: { clock.nowSec() }
            )
        )

        // Hold storage lock with a slow hydrate(A) write
        await storage.pauseNextSetItem()
        let hydrateATask = Task {
            await client.hydrate(
                principalId: "prn_A",
                accessToken: "jwt_A",
                refreshToken: "asr_A",
                expiresAt: 1_700_000_600
            )
        }
        await storage.waitUntilSetItemEntered()

        // Launch revoke() while storage lock is held; memory must clear immediately before awaiting storage
        let revokeTask = Task { try await client.revoke() }
        for _ in 0..<200 {
            if await client.getPrincipalId() == nil { break }
            try await Task.sleep(nanoseconds: 1_000_000)
        }
        let principalAfterRevokeStart = await client.getPrincipalId()
        XCTAssertNil(principalAfterRevokeStart, "revoke() must clear actor memory before awaiting storage lock")

        // Interleave hydrate(B) while storage lock is still held by hydrate(A)
        let hydrateBTask = Task {
            await client.hydrate(
                principalId: "prn_B",
                accessToken: "jwt_B",
                refreshToken: "asr_B",
                expiresAt: 1_700_001_600
            )
        }
        for _ in 0..<200 {
            if await client.getPrincipalId() == "prn_B" { break }
            try await Task.sleep(nanoseconds: 1_000_000)
        }
        let principalAfterHydrateBStart = await client.getPrincipalId()
        XCTAssertEqual(principalAfterHydrateBStart, "prn_B")

        // Release slow write: FIFO lock runs hydrate(A) setItem -> revoke() get/remove -> hydrate(B) setItem
        await storage.resumeSetItem()
        await hydrateATask.value
        try await revokeTask.value
        await hydrateBTask.value

        let revokedToken = await revokedTokens.lastCookie(for: "/v1/sessions/revoke")
        XCTAssertEqual(revokedToken, "asr_A")
        let finalPrincipal = await client.getPrincipalId()
        XCTAssertEqual(finalPrincipal, "prn_B")
        let finalStored = await storage.getItem("anonsession.refresh_token")
        XCTAssertEqual(finalStored, "asr_B")
        let cached = try await client.ensureSession()
        XCTAssertEqual(cached.principalId, "prn_B")
        XCTAssertEqual(cached.accessToken, "jwt_B")
    }

    func testRevokeInterleavedWithHydrateCookieMode() async throws {
        let clock = TestClock(initialMs: 1_700_000_000_000)
        let revokeEntered = AsyncGate()
        let revokeGate = AsyncGate()
        let seenCookies = CookieLog()

        let transport = MockHTTPTransport { request, _ in
            await seenCookies.record(path: request.url.path, cookie: request.headerValue("Cookie"))
            if request.url.path == "/v1/sessions/refresh" {
                return MockHTTPTransport.encodableResponse(
                    setCookieHeaders: ["as_refresh=cookie_A; HttpOnly; Path=/"],
                    value: RefreshSessionResponse(
                        principalId: "prn_A",
                        accessToken: "jwt_A",
                        refreshToken: nil,
                        expiresIn: 600,
                        expiresAt: 1_700_000_600,
                        alg: .es256
                    )
                )
            }
            if request.url.path == "/v1/sessions/revoke" {
                await revokeEntered.open()
                await revokeGate.wait()
                return AnonSessionHTTPResponse(statusCode: 200, body: Data("{}".utf8))
            }
            return MockHTTPTransport.errorResponse(statusCode: 404, code: "not_found", message: "not found")
        }

        let client = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                transport: .cookie,
                transportLayer: transport,
                nowSec: { clock.nowSec() }
            )
        )

        _ = try await client.refresh()
        let initialPrincipal = await client.getPrincipalId()
        XCTAssertEqual(initialPrincipal, "prn_A")

        let revokeTask = Task { try await client.revoke() }
        await revokeEntered.wait()

        await client.hydrate(
            principalId: "prn_B",
            accessToken: "jwt_B",
            refreshToken: nil,
            expiresAt: 1_700_001_600
        )

        await revokeGate.open()
        try await revokeTask.value

        let revokedCookie = await seenCookies.lastCookie(for: "/v1/sessions/revoke")
        XCTAssertEqual(revokedCookie, "as_refresh=cookie_A")
        let finalPrincipal = await client.getPrincipalId()
        XCTAssertEqual(finalPrincipal, "prn_B")
        let active = try await client.ensureSession()
        XCTAssertEqual(active.principalId, "prn_B")
        XCTAssertEqual(active.accessToken, "jwt_B")
    }

    func testRevokeQueuedBehindSlowStorageWriteFollowedImmediatelyByEnsureSession() async throws {
        let clock = TestClock(initialMs: 1_700_000_000_000)
        let storage = GatedTokenStorage()
        let revokedTokens = CookieLog()
        let refreshCounter = PollCounter()
        let mintCounter = PollCounter()

        let transport = MockHTTPTransport { request, _ in
            if request.url.path == "/v1/sessions/revoke" {
                let body = try TestJWTBuilder.decodeRequestJSON(request)
                await revokedTokens.record(path: request.url.path, cookie: body["refresh_token"]?.stringValue)
                return AnonSessionHTTPResponse(statusCode: 200, body: Data("{}".utf8))
            }
            if request.url.path == "/v1/sessions/refresh" {
                _ = await refreshCounter.increment()
                return MockHTTPTransport.encodableResponse(
                    value: RefreshSessionResponse(
                        principalId: "prn_unexpected",
                        accessToken: "jwt_unexpected",
                        refreshToken: "asr_unexpected",
                        expiresIn: 600,
                        expiresAt: 1_700_000_600,
                        alg: .es256
                    )
                )
            }
            if request.url.path == "/v1/sessions" {
                _ = await mintCounter.increment()
                return MockHTTPTransport.encodableResponse(
                    value: MintSessionResponse(
                        principalId: "prn_fresh",
                        accessToken: "jwt_fresh",
                        refreshToken: "asr_fresh",
                        expiresIn: 600,
                        expiresAt: 1_700_001_600,
                        alg: .es256
                    )
                )
            }
            return MockHTTPTransport.errorResponse(statusCode: 404, code: "not_found", message: "not found")
        }

        let client = AnonSessionClient(
            options: AnonSessionClientOptions(
                publishableKey: "pk_test",
                storage: storage,
                transportLayer: transport,
                nowSec: { clock.nowSec() }
            )
        )

        await storage.pauseNextSetItem()
        let hydrateATask = Task {
            await client.hydrate(
                principalId: "prn_A",
                accessToken: "jwt_A",
                refreshToken: "asr_A",
                expiresAt: 1_700_000_600
            )
        }
        await storage.waitUntilSetItemEntered()

        let revokeTask = Task { try await client.revoke() }
        for _ in 0..<200 {
            if await client.getPrincipalId() == nil { break }
            try await Task.sleep(nanoseconds: 1_000_000)
        }
        let principalAfterRevokeStart = await client.getPrincipalId()
        XCTAssertNil(principalAfterRevokeStart)

        let ensureTask = Task { try await client.ensureSession() }
        try await Task.sleep(nanoseconds: 10_000_000)

        await storage.resumeSetItem()
        await hydrateATask.value
        let session = try await ensureTask.value
        try await revokeTask.value

        XCTAssertEqual(session.principalId, "prn_fresh")
        XCTAssertEqual(session.accessToken, "jwt_fresh")
        let revokedToken = await revokedTokens.lastCookie(for: "/v1/sessions/revoke")
        XCTAssertEqual(revokedToken, "asr_A")
        let refreshCalls = await refreshCounter.value()
        XCTAssertEqual(refreshCalls, 0)
        let mintCalls = await mintCounter.value()
        XCTAssertEqual(mintCalls, 1)
        let finalPrincipal = await client.getPrincipalId()
        XCTAssertEqual(finalPrincipal, "prn_fresh")
        let finalStored = await storage.getItem("anonsession.refresh_token")
        XCTAssertEqual(finalStored, "asr_fresh")
    }
}

private actor PollCounter {
    private var count = 0
    func increment() -> Int {
        count += 1
        return count
    }

    func value() -> Int {
        count
    }
}

private actor AsyncGate {
    private var opened = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func wait() async {
        if opened { return }
        await withCheckedContinuation { continuation in
            waiters.append(continuation)
        }
    }

    func open() {
        opened = true
        let pending = waiters
        waiters.removeAll()
        for waiter in pending {
            waiter.resume()
        }
    }
}

private actor CookieLog {
    private var entries: [(path: String, cookie: String?)] = []

    func record(path: String, cookie: String?) {
        entries.append((path, cookie))
    }

    func lastCookie(for path: String) -> String? {
        entries.last(where: { $0.path == path })?.cookie
    }
}

private actor GatedTokenStorage: TokenStorage {
    private var values: [String: String] = [:]
    private var shouldPauseSetItem = false
    private var setItemEntered = false
    private var enteredWaiters: [CheckedContinuation<Void, Never>] = []
    private var resumeWaiters: [CheckedContinuation<Void, Never>] = []
    private var shouldPauseGetItem = false
    private var getItemEntered = false
    private var getItemResumed = false
    private var getEnteredWaiters: [CheckedContinuation<Void, Never>] = []
    private var getResumeWaiters: [CheckedContinuation<Void, Never>] = []

    func pauseNextSetItem() {
        shouldPauseSetItem = true
        setItemEntered = false
    }

    func waitUntilSetItemEntered() async {
        if setItemEntered { return }
        await withCheckedContinuation { continuation in
            enteredWaiters.append(continuation)
        }
    }

    func resumeSetItem() {
        shouldPauseSetItem = false
        let pending = resumeWaiters
        resumeWaiters.removeAll()
        for waiter in pending {
            waiter.resume()
        }
    }

    func pauseNextGetItem() {
        shouldPauseGetItem = true
        getItemEntered = false
        getItemResumed = false
    }

    func waitUntilGetItemEntered() async {
        if getItemEntered { return }
        await withCheckedContinuation { continuation in
            getEnteredWaiters.append(continuation)
        }
    }

    func resumeGetItem() {
        shouldPauseGetItem = false
        getItemResumed = true
        let pending = getResumeWaiters
        getResumeWaiters.removeAll()
        for waiter in pending {
            waiter.resume()
        }
    }

    func getItem(_ key: String) async -> String? {
        if shouldPauseGetItem {
            shouldPauseGetItem = false
            getItemEntered = true
            let waiters = getEnteredWaiters
            getEnteredWaiters.removeAll()
            for waiter in waiters {
                waiter.resume()
            }
            if !getItemResumed {
                await withCheckedContinuation { continuation in
                    getResumeWaiters.append(continuation)
                }
            }
        }
        return values[key]
    }

    func setItem(_ key: String, value: String) async {
        if shouldPauseSetItem {
            setItemEntered = true
            let waiters = enteredWaiters
            enteredWaiters.removeAll()
            for waiter in waiters {
                waiter.resume()
            }
            await withCheckedContinuation { continuation in
                resumeWaiters.append(continuation)
            }
        }
        values[key] = value
    }

    func removeItem(_ key: String) async {
        values.removeValue(forKey: key)
    }
}
