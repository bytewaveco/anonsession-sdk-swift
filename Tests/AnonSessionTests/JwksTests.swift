import AnonSession
import Foundation
import XCTest

final class JwksTests: XCTestCase {
    func testVerifyRealES256AndRS256Tokens() async throws {
        let esKey = ES256TestKeyPair(kid: "es_key_1")
        let rsKey = try RS256TestKeyPair(kid: "rs_key_1")
        let jwksDoc = JwksDocument(keys: [esKey.jwk, rsKey.jwk])
        let clock = TestClock(initialMs: 1_700_000_100_000)

        let transport = MockHTTPTransport { _, _ in
            MockHTTPTransport.encodableResponse(value: jwksDoc)
        }

        let verifier = JwksVerifier(
            options: JwksVerifierOptions(
                jwksURL: "https://api.anonsession.com/v1/projects/prj_123/.well-known/jwks.json",
                expectedIssuer: "https://api.anonsession.com/v1/projects/prj_123",
                expectedAudience: "prj_123",
                transport: transport,
                nowMs: { clock.nowMs() }
            )
        )

        let payload = TestJWTBuilder.defaultAnonPayload(
            iat: 1_700_000_000,
            exp: 1_700_000_900,
            ctx: ["role": .string("guest"), "count": .int(3)]
        )
        let esToken = try esKey.signJWT(payload: payload)
        let esClaims = try await verifier.verifyAnonToken(esToken)
        XCTAssertEqual(esClaims.sub, "prn_01950000-0000-7000-8000-000000000001")
        XCTAssertEqual(esClaims.aud, "prj_123")
        XCTAssertEqual(esClaims.jti, "tok_123")
        XCTAssertTrue(esClaims.anon)
        XCTAssertEqual(esClaims.ctx["role"], .string("guest"))

        // Array audience should also match
        let rsPayload = TestJWTBuilder.defaultAnonPayload(
            aud: .array([.string("other"), .string("prj_123")]),
            iat: 1_700_000_000,
            exp: 1_700_000_900
        )
        let rsToken = try rsKey.signJWT(payload: rsPayload)
        let rsClaims = try await verifier.verifyAnonToken(rsToken)
        XCTAssertEqual(rsClaims.sub, "prn_01950000-0000-7000-8000-000000000001")

        // Cached JWKS should mean only 1 HTTP fetch for both tokens
        let fetches = await transport.requestCount()
        XCTAssertEqual(fetches, 1)

        // Tampered payload must fail signature verification
        let parts = esToken.split(separator: ".")
        let tamperedPayload = Base64URL.encode(
            try JSONEncoder().encode(JSONValue.object(TestJWTBuilder.defaultAnonPayload(sub: "prn_evil")))
        )
        let tampered = "\(parts[0]).\(tamperedPayload).\(parts[2])"
        do {
            _ = try await verifier.verifyAnonToken(tampered)
            XCTFail("Expected invalid_signature")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.status, 401)
            XCTAssertEqual(error.code, "invalid_signature")
        }
    }

    func testAlgorithmConfusionAndClaimsRejection() async throws {
        let esKey = ES256TestKeyPair(kid: "es_key_1", jwkAlg: "ES256")
        let clock = TestClock(initialMs: 1_700_000_500_000)
        let transport = MockHTTPTransport { _, _ in
            MockHTTPTransport.encodableResponse(value: JwksDocument(keys: [esKey.jwk]))
        }
        let verifier = JwksVerifier(
            options: JwksVerifierOptions(
                jwksURL: "https://api.anonsession.com/v1/projects/prj_123/.well-known/jwks.json",
                expectedIssuer: "https://api.anonsession.com/v1/projects/prj_123",
                expectedAudience: "prj_123",
                clockToleranceSeconds: 30,
                transport: transport,
                nowMs: { clock.nowMs() }
            )
        )

        // Disallowed algorithms
        for badAlg in ["none", "HS256", "EdDSA"] {
            let tok = try TestJWTBuilder.buildToken(
                header: ["alg": .string(badAlg), "kid": .string("es_key_1")],
                payload: TestJWTBuilder.defaultAnonPayload()
            )
            do {
                _ = try await verifier.verifyAnonToken(tok)
                XCTFail("Expected disallowed_alg for \(badAlg)")
            } catch let error as AnonSessionError {
                XCTAssertEqual(error.code, "disallowed_alg")
            }
        }

        // Empty alg
        let emptyAlg = try TestJWTBuilder.buildToken(
            header: ["alg": .string(""), "kid": .string("es_key_1")],
            payload: TestJWTBuilder.defaultAnonPayload()
        )
        do {
            _ = try await verifier.verifyAnonToken(emptyAlg)
            XCTFail("Expected missing_jwt_header")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.code, "missing_jwt_header")
        }

        // header.alg != jwk.alg
        let mismatch = try TestJWTBuilder.buildToken(
            header: ["alg": .string("RS256"), "kid": .string("es_key_1")],
            payload: TestJWTBuilder.defaultAnonPayload()
        )
        do {
            _ = try await verifier.verifyAnonToken(mismatch)
            XCTFail("Expected alg_mismatch")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.code, "alg_mismatch")
        }

        // Expired beyond 30s tolerance
        let expiredToken = try esKey.signJWT(
            payload: TestJWTBuilder.defaultAnonPayload(exp: 1_700_000_469)
        )
        do {
            _ = try await verifier.verifyAnonToken(expiredToken)
            XCTFail("Expected token_expired")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.code, "token_expired")
        }

        // Within 30s tolerance succeeds
        let skewedToken = try esKey.signJWT(
            payload: TestJWTBuilder.defaultAnonPayload(exp: 1_700_000_470)
        )
        _ = try await verifier.verifyAnonToken(skewedToken)

        // Not yet valid beyond 30s tolerance
        let futureNbf = try esKey.signJWT(
            payload: TestJWTBuilder.defaultAnonPayload(exp: 1_700_001_000, nbf: 1_700_000_531)
        )
        do {
            _ = try await verifier.verifyAnonToken(futureNbf)
            XCTFail("Expected token_not_yet_valid")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.code, "token_not_yet_valid")
        }

        // Wrong issuer / audience / non-anon
        let badIss = try esKey.signJWT(
            payload: TestJWTBuilder.defaultAnonPayload(iss: "https://other.example")
        )
        do {
            _ = try await verifier.verifyAnonToken(badIss)
            XCTFail("Expected invalid_issuer")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.code, "invalid_issuer")
        }

        let badAud = try esKey.signJWT(
            payload: TestJWTBuilder.defaultAnonPayload(aud: .string("prj_other"))
        )
        do {
            _ = try await verifier.verifyAnonToken(badAud)
            XCTFail("Expected invalid_audience")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.code, "invalid_audience")
        }

        let notAnon = try esKey.signJWT(
            payload: TestJWTBuilder.defaultAnonPayload(anon: false)
        )
        do {
            _ = try await verifier.verifyAnonToken(notAnon)
            XCTFail("Expected not_anonymous")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.code, "not_anonymous")
        }
    }

    func testMLDSAUnsupportedAndCustomVerifier() async throws {
        let pqc44Key = JwkKey(
            kty: "AKP",
            kid: "pqc_44",
            alg: "ML-DSA-44",
            use: "sig",
            pub: Base64URL.encode(Data(repeating: 0xAB, count: 1312))
        )
        let pqc65Key = JwkKey(
            kty: "AKP",
            kid: "pqc_65",
            alg: "ML-DSA-65",
            use: "sig",
            pub: Base64URL.encode(Data(repeating: 0xCD, count: 1952))
        )
        let clock = TestClock(initialMs: 1_700_000_100_000)
        let transport = MockHTTPTransport { _, _ in
            MockHTTPTransport.encodableResponse(value: JwksDocument(keys: [pqc44Key, pqc65Key]))
        }

        let tok44 = try TestJWTBuilder.buildToken(
            header: ["alg": .string("ML-DSA-44"), "kid": .string("pqc_44")],
            payload: TestJWTBuilder.defaultAnonPayload()
        )
        let tok65 = try TestJWTBuilder.buildToken(
            header: ["alg": .string("ML-DSA-65"), "kid": .string("pqc_65")],
            payload: TestJWTBuilder.defaultAnonPayload()
        )

        let defaultVerifier = JwksVerifier(
            options: JwksVerifierOptions(
                jwksURL: "https://api.anonsession.com/v1/projects/prj_123/.well-known/jwks.json",
                expectedIssuer: "https://api.anonsession.com/v1/projects/prj_123",
                expectedAudience: "prj_123",
                transport: transport,
                nowMs: { clock.nowMs() }
            )
        )

        for tok in [tok44, tok65] {
            do {
                _ = try await defaultVerifier.verifyAnonToken(tok)
                XCTFail("Expected 501 pqc_runtime_unsupported")
            } catch let error as AnonSessionError {
                XCTAssertEqual(error.status, 501)
                XCTAssertEqual(error.code, "pqc_runtime_unsupported")
            }
        }

        let customVerifier = JwksVerifier(
            options: JwksVerifierOptions(
                jwksURL: "https://api.anonsession.com/v1/projects/prj_123/.well-known/jwks.json",
                expectedIssuer: "https://api.anonsession.com/v1/projects/prj_123",
                expectedAudience: "prj_123",
                transport: transport,
                verifyAlgorithm: { alg, jwk, _, _ in
                    (alg == "ML-DSA-44" || alg == "ML-DSA-65") && jwk.kty == "AKP"
                },
                nowMs: { clock.nowMs() }
            )
        )

        let claims44 = try await customVerifier.verifyAnonToken(tok44)
        let claims65 = try await customVerifier.verifyAnonToken(tok65)
        XCTAssertEqual(claims44.sub, "prn_01950000-0000-7000-8000-000000000001")
        XCTAssertEqual(claims65.sub, "prn_01950000-0000-7000-8000-000000000001")
    }

    func testKeyRotationConcurrentKidMissAndStaleFailureBackoff() async throws {
        let key1 = ES256TestKeyPair(kid: "kid_1")
        let key2 = ES256TestKeyPair(kid: "kid_2")
        let clock = TestClock(initialMs: 1_700_000_100_000)

        let state = RotationMockState(doc: JwksDocument(keys: [key1.jwk]))
        let transport = MockHTTPTransport { _, _ in
            let (doc, delayNs, shouldFail) = await state.nextResponse()
            if delayNs > 0 {
                try await Task.sleep(nanoseconds: delayNs)
            }
            if shouldFail {
                return MockHTTPTransport.errorResponse(statusCode: 503, code: "unavailable", message: "JWKS down")
            }
            return MockHTTPTransport.encodableResponse(value: doc)
        }

        let verifier = JwksVerifier(
            options: JwksVerifierOptions(
                jwksURL: "https://api.anonsession.com/v1/projects/prj_123/.well-known/jwks.json",
                expectedIssuer: "https://api.anonsession.com/v1/projects/prj_123",
                expectedAudience: "prj_123",
                cacheTtlMs: 60_000,
                maxStaleMs: 600_000,
                kidMissCooldownMs: 30_000,
                failureBackoffMs: 30_000,
                transport: transport,
                nowMs: { clock.nowMs() }
            )
        )

        // Initial fill with kid_1
        let tok1 = try key1.signJWT(payload: TestJWTBuilder.defaultAnonPayload(exp: 1_700_005_000))
        _ = try await verifier.verifyAnonToken(tok1)
        let countAfterInit = await transport.requestCount()
        XCTAssertEqual(countAfterInit, 1)

        // Rotate to kid_2 with slow refresh so concurrent kid-miss callers join the same active refresh!
        await state.configure(doc: JwksDocument(keys: [key1.jwk, key2.jwk]), delayNs: 80_000_000, shouldFail: false)
        let tok2 = try key2.signJWT(payload: TestJWTBuilder.defaultAnonPayload(exp: 1_700_005_000))

        async let verifyA = verifier.verifyAnonToken(tok2)
        async let verifyB = verifier.verifyAnonToken(tok2)
        let (resA, resB) = try await (verifyA, verifyB)
        XCTAssertEqual(resA.sub, resB.sub)

        let countAfterRotation = await transport.requestCount()
        XCTAssertEqual(countAfterRotation, 2, "Concurrent kid-miss callers must coalesce onto a single refresh")

        // Unknown kid within kidMissCooldownMs must NOT refetch immediately
        let unknownTok = try ES256TestKeyPair(kid: "kid_nonexistent").signJWT(
            payload: TestJWTBuilder.defaultAnonPayload(exp: 1_700_005_000)
        )
        do {
            _ = try await verifier.verifyAnonToken(unknownTok)
            XCTFail("Expected unknown_kid")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.status, 401)
            XCTAssertEqual(error.code, "unknown_kid")
        }
        let countDuringCooldown = await transport.requestCount()
        XCTAssertEqual(countDuringCooldown, 2, "Unknown kid during cooldown must not trigger another JWKS fetch")

        // Advance past cacheTtlMs (60s) and simulate upstream outage: should serve stale keys and activate failure backoff
        clock.advance(ms: 65_000)
        await state.configure(doc: JwksDocument(keys: []), delayNs: 0, shouldFail: true)

        _ = try await verifier.verifyAnonToken(tok1)
        let countAfterFirstOutage = await transport.requestCount()
        XCTAssertEqual(countAfterFirstOutage, 3)

        // Second call within failureBackoffMs (30s) must serve stale key WITHOUT hitting upstream
        clock.advance(ms: 10_000)
        _ = try await verifier.verifyAnonToken(tok1)
        let countDuringBackoff = await transport.requestCount()
        XCTAssertEqual(countDuringBackoff, 3, "Failure backoff must suppress retries while serving eligible stale keys")

        // Unknown kid within failureBackoffMs MUST ALSO respect failureBackoffMs and NOT hit upstream
        let unknownDuringBackoff = try ES256TestKeyPair(kid: "kid_during_backoff").signJWT(
            payload: TestJWTBuilder.defaultAnonPayload(exp: 1_700_005_000)
        )
        do {
            _ = try await verifier.verifyAnonToken(unknownDuringBackoff)
            XCTFail("Expected unknown_kid during failure backoff")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.status, 401)
            XCTAssertEqual(error.code, "unknown_kid")
        }
        let countAfterUnknownDuringBackoff = await transport.requestCount()
        XCTAssertEqual(
            countAfterUnknownDuringBackoff,
            3,
            "Unknown kid during failureBackoff must NOT bypass failureBackoff to hit upstream"
        )

        // Advance past maxStaleMs (600s) and failureBackoffMs: must fail with jwks_fetch_failed
        clock.advance(ms: 600_000)
        do {
            _ = try await verifier.verifyAnonToken(tok1)
            XCTFail("Expected jwks_fetch_failed past maxStaleMs")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.code, "jwks_fetch_failed")
        }
    }

    func testUnknownKidOnStaleOutageDoesNotDoubleFetch() async throws {
        let key1 = ES256TestKeyPair(kid: "kid_1")
        let unknownKey = ES256TestKeyPair(kid: "kid_missing")
        let clock = TestClock(initialMs: 1_700_000_100_000)
        let state = RotationMockState(doc: JwksDocument(keys: [key1.jwk]))

        let transport = MockHTTPTransport { _, _ in
            let (doc, _, shouldFail) = await state.nextResponse()
            if shouldFail {
                return MockHTTPTransport.errorResponse(statusCode: 503, code: "unavailable", message: "down")
            }
            return MockHTTPTransport.encodableResponse(value: doc)
        }

        let verifier = JwksVerifier(
            options: JwksVerifierOptions(
                jwksURL: "https://api.anonsession.com/v1/projects/prj_123/.well-known/jwks.json",
                expectedIssuer: "https://api.anonsession.com/v1/projects/prj_123",
                expectedAudience: "prj_123",
                cacheTtlMs: 60_000,
                maxStaleMs: 600_000,
                kidMissCooldownMs: 0,
                failureBackoffMs: 30_000,
                transport: transport,
                nowMs: { clock.nowMs() }
            )
        )

        // Fill cache
        let tok1 = try key1.signJWT(payload: TestJWTBuilder.defaultAnonPayload(exp: 1_700_005_000))
        _ = try await verifier.verifyAnonToken(tok1)
        let initCount = await transport.requestCount()
        XCTAssertEqual(initCount, 1)

        // Cache becomes stale and upstream starts failing; unknown kid triggers ONE refresh failure,
        // and must NOT immediately do a second forced refresh even with kidMissCooldownMs == 0!
        clock.advance(ms: 65_000)
        await state.configure(doc: JwksDocument(keys: []), delayNs: 0, shouldFail: true)
        let unknownTok = try unknownKey.signJWT(payload: TestJWTBuilder.defaultAnonPayload(exp: 1_700_005_000))
        do {
            _ = try await verifier.verifyAnonToken(unknownTok)
            XCTFail("Expected unknown_kid")
        } catch let error as AnonSessionError {
            XCTAssertEqual(error.status, 401)
            XCTAssertEqual(error.code, "unknown_kid")
        }
        let afterStaleUnknownCount = await transport.requestCount()
        XCTAssertEqual(afterStaleUnknownCount, 2, "Stale refresh failure on unknown kid must respect failureBackoff and not double-fetch")
    }

    func testPeekUnverifiedJwtClaims() throws {
        let tok = try TestJWTBuilder.buildToken(
            header: ["alg": .string("ES256"), "kid": .string("k1")],
            payload: TestJWTBuilder.defaultAnonPayload(aud: .array([.string("prj_1"), .string("prj_2")]))
        )
        let peek = try XCTUnwrap(peekUnverifiedJwtClaims(tok))
        XCTAssertEqual(peek.iss, "https://api.anonsession.com/v1/projects/prj_123")
        XCTAssertEqual(peek.aud, ["prj_1", "prj_2"])
        XCTAssertEqual(peek.anon, true)
        XCTAssertNil(peekUnverifiedJwtClaims("not-a-jwt"))
    }
}

private actor RotationMockState {
    private var doc: JwksDocument
    private var delayNs: UInt64 = 0
    private var shouldFail = false

    init(doc: JwksDocument) {
        self.doc = doc
    }

    func configure(doc: JwksDocument, delayNs: UInt64, shouldFail: Bool) {
        self.doc = doc
        self.delayNs = delayNs
        self.shouldFail = shouldFail
    }

    func nextResponse() -> (JwksDocument, UInt64, Bool) {
        (doc, delayNs, shouldFail)
    }
}
