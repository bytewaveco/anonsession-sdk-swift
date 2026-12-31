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
}

private actor PollCounter {
    private var count = 0
    func increment() -> Int {
        count += 1
        return count
    }
}
