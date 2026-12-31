import AnonSession
import Crypto
import Foundation
import XCTest

final class ServerTests: XCTestCase {
    func testVerifyResolveLinkCacheAndExternalIdFastPath() async throws {
        let esKey = ES256TestKeyPair(kid: "srv_k1")
        let clock = TestClock(initialMs: 1_700_000_100_000)
        let resolveShouldFail = AsyncFlag()

        let transport = MockHTTPTransport { request, _ in
            if request.url.path == "/v1/projects/prj_srv/.well-known/jwks.json" {
                return MockHTTPTransport.encodableResponse(value: JwksDocument(keys: [esKey.jwk]))
            }
            if request.url.path == "/v1/principals/resolve" {
                if await resolveShouldFail.get() {
                    return MockHTTPTransport.errorResponse(statusCode: 503, code: "unavailable", message: "down")
                }
                let body = try TestJWTBuilder.decodeRequestJSON(request)
                let uid = body["provider_user_id"]?.stringValue
                if uid == "usr_linked" {
                    return MockHTTPTransport.encodableResponse(
                        value: ResolveProviderResponse(found: true, principalId: "prn_from_graph", externalIdSynced: false)
                    )
                }
                return MockHTTPTransport.encodableResponse(
                    value: ResolveProviderResponse(found: false, principalId: nil, externalIdSynced: false)
                )
            }
            return MockHTTPTransport.errorResponse(statusCode: 404, code: "not_found", message: "not found")
        }

        let server = AnonSessionServer(
            options: AnonSessionServerOptions(
                projectId: "prj_srv",
                secretKey: "sk_test",
                transport: transport,
                nowMs: { clock.nowMs() }
            )
        )

        let token = try esKey.signJWT(
            payload: TestJWTBuilder.defaultAnonPayload(
                iss: "https://api.anonsession.com/v1/projects/prj_srv",
                sub: "prn_guest_99",
                aud: .string("prj_srv"),
                iat: 1_700_000_000,
                exp: 1_700_000_900
            )
        )

        // 1. Standalone verifyToken & verifyHeaders
        let claims = try await server.verifyToken(token)
        XCTAssertEqual(claims.sub, "prn_guest_99")

        let guest = await server.verifyHeaders(["authorization": "Bearer \(token)"])
        XCTAssertEqual(guest?.principalId, "prn_guest_99")
        let missingGuest = await server.verifyHeaders(["Authorization": "Basic abc"])
        XCTAssertNil(missingGuest)

        // 2. Guest-only resolve
        let resolvedGuest = try await server.resolve(headers: ["Authorization": "Bearer \(token)"])
        XCTAssertEqual(resolvedGuest?.kind, .anonymous)
        XCTAssertEqual(resolvedGuest?.principalId, "prn_guest_99")

        // 3. Authenticated user with prn_ externalId SKIPS /v1/principals/resolve completely
        let preResolveCount = await transport.requestCount()
        let fastPath = try await server.resolveHeaders(
            ["Authorization": "Bearer \(token)"],
            authenticatedUser: AuthenticatedUserInput(
                provider: "workos",
                userId: "usr_fast",
                externalId: "prn_fast_ext",
                email: "fast@example.com",
                orgId: "org_1"
            )
        )
        XCTAssertEqual(fastPath?.kind, .authenticated)
        XCTAssertEqual(fastPath?.principalId, "prn_fast_ext")
        XCTAssertEqual(fastPath?.authenticated?.principalLinked, true)
        XCTAssertEqual(fastPath?.authenticated?.orgId, "org_1")
        let afterFastCount = await transport.requestCount()
        XCTAssertEqual(afterFastCount, preResolveCount, "prn_ externalId must skip /v1/principals/resolve")

        // 4. Non-prn_ externalId DOES call /v1/principals/resolve and caches for 60s
        let linked1 = try await server.resolveHeaders(
            [:],
            authenticatedUser: AuthenticatedUserInput(
                provider: "clerk",
                userId: "usr_linked",
                externalId: "legacy_crm_id"
            )
        )
        XCTAssertEqual(linked1?.principalId, "prn_from_graph")
        XCTAssertEqual(linked1?.authenticated?.principalLinked, true)
        let afterFirstResolve = await transport.requestCount()
        XCTAssertEqual(afterFirstResolve, preResolveCount + 1)

        // Within 60s TTL -> cache hit!
        clock.advance(ms: 30_000)
        let linked2 = try await server.resolveHeaders(
            [:],
            authenticatedUser: AuthenticatedUserInput(provider: "clerk", userId: "usr_linked")
        )
        XCTAssertEqual(linked2?.principalId, "prn_from_graph")
        let afterCachedResolve = await transport.requestCount()
        XCTAssertEqual(afterCachedResolve, afterFirstResolve)

        // Past 60s TTL during outage -> stale fallback returns cached link!
        clock.advance(ms: 40_000)
        await resolveShouldFail.set(true)
        let staleFallback = try await server.resolveHeaders(
            [:],
            authenticatedUser: AuthenticatedUserInput(provider: "clerk", userId: "usr_linked")
        )
        XCTAssertEqual(staleFallback?.principalId, "prn_from_graph")
    }

    func testAllFourClaimModesCookieIsolationAndHooks() async throws {
        let hookLog = HookLog()
        let transport = MockHTTPTransport { request, _ in
            // Server must NEVER forward arbitrary incoming Cookie headers or replay Set-Cookie headers
            XCTAssertNil(request.headerValue("Cookie"), "Server must never send Cookie header upstream")

            switch request.url.path {
            case "/v1/sessions":
                return MockHTTPTransport.encodableResponse(
                    setCookieHeaders: ["as_refresh=asr_server_mint; HttpOnly"],
                    value: MintSessionResponse(
                        principalId: "prn_srv_mint",
                        accessToken: "jwt_srv",
                        refreshToken: nil,
                        expiresIn: 600,
                        expiresAt: 1_800_000_000,
                        alg: .es256,
                        deduped: true
                    )
                )
            case "/v1/principals/prn_srv_mint":
                return MockHTTPTransport.encodableResponse(
                    value: PrincipalInfo(
                        id: "prn_srv_mint",
                        projectId: "prj_srv",
                        status: .active,
                        contextJson: #"{"a":1}"#,
                        createdAt: 1,
                        lastSeenAt: 2,
                        expiresAt: 3
                    )
                )
            case "/v1/principals/prn_srv_mint/context":
                return MockHTTPTransport.encodableResponse(
                    value: PrincipalInfo(
                        id: "prn_srv_mint",
                        projectId: "prj_srv",
                        status: .active,
                        contextJson: #"{"a":2}"#,
                        createdAt: 1,
                        lastSeenAt: 2,
                        expiresAt: 3
                    )
                )
            case "/v1/principals/prn_srv_mint/revoke":
                return AnonSessionHTTPResponse(statusCode: 204)
            case "/v1/claims/redirect":
                return MockHTTPTransport.encodableResponse(
                    value: RedirectClaimStarted(ticketId: "clm_r1", state: "st_123", expiresAt: 1_800_000_000)
                )
            case "/v1/claims/deferred":
                return MockHTTPTransport.encodableResponse(
                    value: DeferredClaimCreated(ticketId: "clm_d1", deferredToken: "dct_123", expiresAt: 1_800_000_000)
                )
            case "/v1/claims/complete":
                let body = try TestJWTBuilder.decodeRequestJSON(request)
                let mode = body["mode"]?.stringValue ?? ""
                if mode == "redirect" {
                    return MockHTTPTransport.encodableResponse(
                        setCookieHeaders: ["as_refresh=; Max-Age=0; Path=/"],
                        value: ClaimOutcome(
                            outcome: .promoted,
                            principalId: "prn_promoted",
                            provider: "workos",
                            providerUserId: "usr_a",
                            contextJson: #"{"cart":3}"#,
                            shouldWriteExternalId: true,
                            idempotentReplay: false
                        )
                    )
                }
                if mode == "embedded" {
                    return MockHTTPTransport.encodableResponse(
                        value: ClaimOutcome(
                            outcome: .merged,
                            principalId: "prn_keep",
                            mergedFromPrincipalId: "prn_old",
                            provider: "clerk",
                            providerUserId: "usr_b",
                            contextJson: "{}",
                            shouldWriteExternalId: false,
                            idempotentReplay: true
                        )
                    )
                }
                return MockHTTPTransport.encodableResponse(
                    value: ClaimOutcome(
                        outcome: .promoted,
                        principalId: "prn_other",
                        provider: body["provider"]?.stringValue ?? "",
                        providerUserId: body["provider_user_id"]?.stringValue ?? "",
                        contextJson: "{}"
                    )
                )
            default:
                return MockHTTPTransport.errorResponse(statusCode: 404, code: "not_found", message: "not found")
            }
        }

        let server = AnonSessionServer(
            options: AnonSessionServerOptions(
                projectId: "prj_srv",
                secretKey: "sk_test",
                webhookSecret: "whsec_srv",
                onPromote: { ev in await hookLog.append("promote:\(ev.principalId)") },
                onMerge: { ev in await hookLog.append("merge:\(ev.fromPrincipalId)->\(ev.toPrincipalId)") },
                runHooksOnReplay: true,
                transport: transport
            )
        )

        // Mint (returns Set-Cookie, which must NOT be persisted for subsequent calls!)
        let minted = try await server.mintSession(
            ServerMintSessionOptions(transport: .cookie, context: ["source": .string("ios")], dedupeKey: "dk_1")
        )
        XCTAssertEqual(minted.session.principalId, "prn_srv_mint")
        XCTAssertEqual(minted.setCookie, "as_refresh=asr_server_mint; HttpOnly")

        // Principal management
        let info = try await server.getPrincipal("prn_srv_mint")
        XCTAssertEqual(info.status, .active)
        let updated = try await server.updateContext(principalId: "prn_srv_mint", context: ["a": .int(2)])
        XCTAssertEqual(updated.contextJson, #"{"a":2}"#)
        try await server.revokePrincipal("prn_srv_mint")

        // startRedirectClaim extracts ONLY as_refresh from multi-cookie header
        let incomingHeaders = ["Cookie": "session_id=secret_app_cookie; as_refresh=asr_visitor_1; csrf=tok"]
        let started = try await server.startRedirectClaim(headers: incomingHeaders)
        XCTAssertEqual(started.state, "st_123")

        // Flow A: redirect
        let claimA = try await server.claim(
            headers: incomingHeaders,
            options: ClaimOptions(provider: "workos", userId: "usr_a", state: "st_123")
        )
        XCTAssertEqual(claimA.outcome, .promoted)
        XCTAssertEqual(claimA.context["cart"], .int(3))
        XCTAssertEqual(claimA.clearCookieHeader, "as_refresh=; Max-Age=0; Path=/")

        // Flow B: embedded (replay recovery runs onMerge because runHooksOnReplay == true)
        let claimB = try await server.claim(
            headers: incomingHeaders,
            options: ClaimOptions(provider: "clerk", userId: "usr_b", externalId: "prn_existing")
        )
        XCTAssertEqual(claimB.outcome, .merged)
        XCTAssertTrue(claimB.idempotentReplay)

        // Flow C: handoff
        _ = try await server.claim(
            headers: nil,
            options: ClaimOptions(provider: "twitch", userId: "usr_c", claimCode: "ABCD-1234")
        )

        // Flow D: deferred (unverified email MUST NOT be sent; verified email MUST be sent)
        let deferredCreated = try await server.createDeferredClaim(
            principalId: "prn_srv_mint",
            options: CreateDeferredClaimOptions(ttlSeconds: 86_400, expectedEmail: "buyer@example.com")
        )
        XCTAssertEqual(deferredCreated.deferredToken, "dct_123")

        _ = try await server.claim(
            headers: nil,
            options: ClaimOptions(
                provider: "workos",
                userId: "usr_d1",
                email: "unverified@example.com",
                emailVerified: false,
                deferredToken: "dct_123"
            )
        )
        _ = try await server.claim(
            headers: nil,
            options: ClaimOptions(
                provider: "workos",
                userId: "usr_d2",
                email: "buyer@example.com",
                emailVerified: true,
                deferredToken: "dct_123",
                skipEmailCheck: false
            )
        )

        // Inspect all recorded request bodies for wire parity
        let requests = await transport.recordedRequests()
        let startRedirectReq = try XCTUnwrap(requests.first { $0.url.path == "/v1/claims/redirect" })
        let startRedirectBody = try TestJWTBuilder.decodeRequestJSON(startRedirectReq)
        XCTAssertEqual(startRedirectBody["refresh_token"]?.stringValue, "asr_visitor_1")

        let claimRequests = requests.filter { $0.url.path == "/v1/claims/complete" }
        XCTAssertEqual(claimRequests.count, 5)

        let bodyA = try TestJWTBuilder.decodeRequestJSON(claimRequests[0])
        XCTAssertEqual(bodyA["mode"]?.stringValue, "redirect")
        XCTAssertEqual(bodyA["refresh_token"]?.stringValue, "asr_visitor_1")
        XCTAssertEqual(bodyA["provider_had_external_id"]?.boolValue, false)

        let bodyB = try TestJWTBuilder.decodeRequestJSON(claimRequests[1])
        XCTAssertEqual(bodyB["mode"]?.stringValue, "embedded")
        XCTAssertEqual(bodyB["refresh_token"]?.stringValue, "asr_visitor_1")
        XCTAssertEqual(bodyB["provider_had_external_id"]?.boolValue, true)

        let bodyC = try TestJWTBuilder.decodeRequestJSON(claimRequests[2])
        XCTAssertEqual(bodyC["mode"]?.stringValue, "handoff")
        XCTAssertEqual(bodyC["claim_code"]?.stringValue, "ABCD-1234")
        XCTAssertNil(bodyC["refresh_token"])

        let bodyDUnverified = try TestJWTBuilder.decodeRequestJSON(claimRequests[3])
        XCTAssertEqual(bodyDUnverified["mode"]?.stringValue, "deferred")
        XCTAssertNil(bodyDUnverified["verified_email"], "Unverified email must never be sent as verified_email")

        let bodyDVerified = try TestJWTBuilder.decodeRequestJSON(claimRequests[4])
        XCTAssertEqual(bodyDVerified["mode"]?.stringValue, "deferred")
        XCTAssertEqual(bodyDVerified["verified_email"]?.stringValue, "buyer@example.com")

        // Verify hooks fired (including replay recovery)
        let hooks = await hookLog.values()
        XCTAssertEqual(hooks, ["promote:prn_promoted", "merge:prn_old->prn_keep", "promote:prn_other", "promote:prn_other", "promote:prn_other"])

        // Verify webhook on server
        let ts: Int64 = 1_700_000_000
        let whBody = #"{"principal_ids":["prn_exp"]}"#
        let mac = HMAC<SHA256>.authenticationCode(
            for: Data("\(ts).\(whBody)".utf8),
            using: SymmetricKey(data: Data("whsec_srv".utf8))
        )
        let sig = "t=\(ts),v1=\(mac.map { String(format: "%02x", $0) }.joined())"
        let whEvent = try await server.verifyWebhook(
            headers: [
                "X-AnonSession-Signature": sig,
                "X-AnonSession-Event": "principal.expired",
            ],
            rawBody: whBody,
            options: ServerWebhookOptions(nowSec: ts)
        )
        XCTAssertEqual(whEvent.expired?.principalIds, ["prn_exp"])

        // Missing webhook secret throws 500 missing_webhook_secret
        let serverNoSecret = AnonSessionServer(
            options: AnonSessionServerOptions(projectId: "prj_srv", secretKey: "sk_test", transport: transport)
        )
        do {
            _ = try await serverNoSecret.verifyWebhook(headers: [:], rawBody: "{}")
            XCTFail("Expected missing_webhook_secret")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.status, 500)
            XCTAssertEqual(error.code, "missing_webhook_secret")
        }

        // runHooksOnReplay: false skips hooks on idempotent replay
        let replayHookLog = HookLog()
        let serverSkipReplay = AnonSessionServer(
            options: AnonSessionServerOptions(
                projectId: "prj_srv",
                secretKey: "sk_test",
                onMerge: { ev in await replayHookLog.append("merge:\(ev.fromPrincipalId)") },
                runHooksOnReplay: false,
                transport: transport
            )
        )
        let replayResult = try await serverSkipReplay.claim(
            headers: incomingHeaders,
            options: ClaimOptions(provider: "clerk", userId: "usr_b")
        )
        XCTAssertTrue(replayResult.idempotentReplay)
        let skippedHooks = await replayHookLog.values()
        XCTAssertTrue(skippedHooks.isEmpty, "Hooks must be skipped on replay when runHooksOnReplay is false")
    }
}

private actor AsyncFlag {
    private var value = false
    func set(_ newValue: Bool) { value = newValue }
    func get() -> Bool { value }
}

private actor HookLog {
    private var entries: [String] = []
    func append(_ entry: String) { entries.append(entry) }
    func values() -> [String] { entries }
}
