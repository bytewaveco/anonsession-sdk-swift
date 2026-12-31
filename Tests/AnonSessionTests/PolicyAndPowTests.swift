import AnonSession
import Crypto
import Foundation
import XCTest

final class PolicyAndPowTests: XCTestCase {
    func testVersionConstant() {
        XCTAssertEqual(AnonSessionVersion.current, "0.3.2")
    }

    func testURLSessionIsolatedConfiguration() {
        let config = URLSessionHTTPTransport.makeIsolatedConfiguration()
        XCTAssertFalse(config.httpShouldSetCookies)
        XCTAssertNil(config.httpCookieStorage)
        XCTAssertEqual(config.httpCookieAcceptPolicy, .never)
        XCTAssertEqual(config.timeoutIntervalForRequest, 30)
        XCTAssertEqual(config.timeoutIntervalForResource, 60)
    }

    func testAllowedSigningAlgsAndHeaderPolicy() {
        XCTAssertEqual(AnonSessionPolicy.allowedSigningAlgs, [.es256, .mlDsa44, .mlDsa65, .rs256])
        XCTAssertTrue(AnonSessionPolicy.isAllowedSigningAlg("ES256"))
        XCTAssertTrue(AnonSessionPolicy.isAllowedSigningAlg("RS256"))
        XCTAssertTrue(AnonSessionPolicy.isAllowedSigningAlg("ML-DSA-44"))
        XCTAssertTrue(AnonSessionPolicy.isAllowedSigningAlg("ML-DSA-65"))
        XCTAssertFalse(AnonSessionPolicy.isAllowedSigningAlg("none"))
        XCTAssertFalse(AnonSessionPolicy.isAllowedSigningAlg("HS256"))
        XCTAssertFalse(AnonSessionPolicy.isAllowedSigningAlg("EdDSA"))
        XCTAssertFalse(AnonSessionPolicy.isAllowedSigningAlg(""))

        XCTAssertEqual(
            AnonSessionPolicy.validateJwtHeaderPolicy(headerAlg: nil, headerKid: "k1", jwkAlg: nil),
            .rejected(.missingJwtHeader)
        )
        XCTAssertEqual(
            AnonSessionPolicy.validateJwtHeaderPolicy(headerAlg: "ES256", headerKid: "", jwkAlg: nil),
            .rejected(.missingJwtHeader)
        )
        XCTAssertEqual(
            AnonSessionPolicy.validateJwtHeaderPolicy(headerAlg: "HS256", headerKid: "k1", jwkAlg: nil),
            .rejected(.disallowedAlg)
        )
        XCTAssertEqual(
            AnonSessionPolicy.validateJwtHeaderPolicy(headerAlg: "ES256", headerKid: "k1", jwkAlg: "RS256"),
            .rejected(.algMismatch)
        )
        XCTAssertEqual(
            AnonSessionPolicy.validateJwtHeaderPolicy(headerAlg: "ES256", headerKid: "k1", jwkAlg: "ES256"),
            .ok
        )
    }

    func testValidateJwtClaimsPolicy() {
        let baseCfg = JwtClaimsPolicyConfig(
            nowSec: 1_000,
            clockToleranceSec: 30,
            expectedIssuer: "https://api.anonsession.com/v1/projects/prj_1",
            requireAudience: true,
            requireAnon: true,
            requireExp: true
        )

        XCTAssertEqual(
            AnonSessionPolicy.validateJwtClaimsPolicy(
                JwtClaimsPolicyInput(exp: nil, iss: baseCfg.expectedIssuer, audMatch: true, sub: "prn_1", anon: true),
                config: baseCfg
            ),
            .rejected(.missingExp)
        )
        XCTAssertEqual(
            AnonSessionPolicy.validateJwtClaimsPolicy(
                JwtClaimsPolicyInput(exp: 969, iss: baseCfg.expectedIssuer, audMatch: true, sub: "prn_1", anon: true),
                config: baseCfg
            ),
            .rejected(.tokenExpired)
        )
        XCTAssertEqual(
            AnonSessionPolicy.validateJwtClaimsPolicy(
                JwtClaimsPolicyInput(exp: 970, iss: baseCfg.expectedIssuer, audMatch: true, sub: "prn_1", anon: true),
                config: baseCfg
            ),
            .ok
        )
        XCTAssertEqual(
            AnonSessionPolicy.validateJwtClaimsPolicy(
                JwtClaimsPolicyInput(exp: 1_200, nbf: 1_031, iss: baseCfg.expectedIssuer, audMatch: true, sub: "prn_1", anon: true),
                config: baseCfg
            ),
            .rejected(.tokenNotYetValid)
        )
        XCTAssertEqual(
            AnonSessionPolicy.validateJwtClaimsPolicy(
                JwtClaimsPolicyInput(exp: 1_200, nbf: 1_030, iss: baseCfg.expectedIssuer, audMatch: true, sub: "prn_1", anon: true),
                config: baseCfg
            ),
            .ok
        )
        XCTAssertEqual(
            AnonSessionPolicy.validateJwtClaimsPolicy(
                JwtClaimsPolicyInput(exp: 1_200, iss: "https://evil.example", audMatch: true, sub: "prn_1", anon: true),
                config: baseCfg
            ),
            .rejected(.invalidIssuer)
        )
        XCTAssertEqual(
            AnonSessionPolicy.validateJwtClaimsPolicy(
                JwtClaimsPolicyInput(exp: 1_200, iss: baseCfg.expectedIssuer, audMatch: false, sub: "prn_1", anon: true),
                config: baseCfg
            ),
            .rejected(.invalidAudience)
        )
        XCTAssertEqual(
            AnonSessionPolicy.validateJwtClaimsPolicy(
                JwtClaimsPolicyInput(exp: 1_200, iss: baseCfg.expectedIssuer, audMatch: true, sub: "", anon: true),
                config: baseCfg
            ),
            .rejected(.missingSubject)
        )
        XCTAssertEqual(
            AnonSessionPolicy.validateJwtClaimsPolicy(
                JwtClaimsPolicyInput(exp: 1_200, iss: baseCfg.expectedIssuer, audMatch: true, sub: "prn_1", anon: false),
                config: baseCfg
            ),
            .rejected(.notAnonymous)
        )
    }

    func testWebhookTimestampAndLeadingZeroBits() {
        XCTAssertTrue(AnonSessionPolicy.isWebhookTimestampValid(timestamp: 1_000, nowSec: 1_300, toleranceSec: 300))
        XCTAssertTrue(AnonSessionPolicy.isWebhookTimestampValid(timestamp: 1_300, nowSec: 1_000, toleranceSec: 300))
        XCTAssertFalse(AnonSessionPolicy.isWebhookTimestampValid(timestamp: 1_000, nowSec: 1_301, toleranceSec: 300))
        XCTAssertFalse(AnonSessionPolicy.isWebhookTimestampValid(timestamp: 0, nowSec: 100, toleranceSec: 300))
        XCTAssertFalse(AnonSessionPolicy.isWebhookTimestampValid(timestamp: 100, nowSec: 100, toleranceSec: -1))

        XCTAssertEqual(AnonSessionPolicy.leadingZeroBitsByte(0x00), 8)
        XCTAssertEqual(AnonSessionPolicy.leadingZeroBitsByte(0x01), 7)
        XCTAssertEqual(AnonSessionPolicy.leadingZeroBitsByte(0x02), 6)
        XCTAssertEqual(AnonSessionPolicy.leadingZeroBitsByte(0x08), 4)
        XCTAssertEqual(AnonSessionPolicy.leadingZeroBitsByte(0x80), 0)

        XCTAssertEqual(AnonSessionPolicy.leadingZeroBits4(0x00, 0x00, 0x00, 0x00), 32)
        XCTAssertEqual(AnonSessionPolicy.leadingZeroBits4(0x00, 0x00, 0x0f, 0xff), 20)
        XCTAssertEqual(AnonSessionPolicy.leadingZeroBits4(0x00, 0x40, 0x00, 0x00), 9)
    }

    func testSessionRefreshPowPrecedenceAndIdentityPredicates() {
        XCTAssertTrue(AnonSessionPolicy.shouldRefreshAccessToken(hasToken: false, expiresAt: 2_000, nowSec: 1_000, leewaySec: 45))
        XCTAssertTrue(AnonSessionPolicy.shouldRefreshAccessToken(hasToken: true, expiresAt: 1_045, nowSec: 1_000, leewaySec: 45))
        XCTAssertFalse(AnonSessionPolicy.shouldRefreshAccessToken(hasToken: true, expiresAt: 1_046, nowSec: 1_000, leewaySec: 45))
        XCTAssertFalse(AnonSessionPolicy.shouldRefreshAccessToken(hasToken: true, expiresAt: 1_001, nowSec: 1_000, leewaySec: -10))

        XCTAssertTrue(AnonSessionPolicy.shouldRetryWithPow(
            AutoPowRetryContext(autoPow: true, hasTurnstileToken: false, status: 403, errorCode: "pow_required")
        ))
        XCTAssertTrue(AnonSessionPolicy.shouldRetryWithPow(
            AutoPowRetryContext(autoPow: true, hasTurnstileToken: false, status: 403, errorCode: "challenge_required")
        ))
        XCTAssertFalse(AnonSessionPolicy.shouldRetryWithPow(
            AutoPowRetryContext(autoPow: true, hasTurnstileToken: true, status: 403, errorCode: "challenge_required")
        ))
        XCTAssertFalse(AnonSessionPolicy.shouldRetryWithPow(
            AutoPowRetryContext(autoPow: false, hasTurnstileToken: false, status: 403, errorCode: "pow_required")
        ))

        XCTAssertEqual(AnonSessionPolicy.selectSessionKind(hasProviderUser: true, hasValidAnonClaims: true), .authenticated)
        XCTAssertEqual(AnonSessionPolicy.selectSessionKind(hasProviderUser: false, hasValidAnonClaims: true), .anonymous)
        XCTAssertEqual(AnonSessionPolicy.selectSessionKind(hasProviderUser: false, hasValidAnonClaims: false), .none)

        let definitiveCodes = [
            "missing_refresh_token",
            "invalid_refresh_token",
            "refresh_token_expired",
            "refresh_token_revoked",
            "refresh_token_reused",
            "principal_not_active",
        ]
        for code in definitiveCodes {
            XCTAssertTrue(AnonSessionPolicy.isDefinitiveRefreshAuthError(status: 401, code: code))
            XCTAssertFalse(AnonSessionPolicy.isDefinitiveRefreshAuthError(status: 500, code: code))
        }
        XCTAssertFalse(AnonSessionPolicy.isDefinitiveRefreshAuthError(status: 401, code: "rate_limited"))

        XCTAssertTrue(AnonSessionPolicy.canSendVerifiedEmail(email: "a@example.com", emailVerified: true))
        XCTAssertFalse(AnonSessionPolicy.canSendVerifiedEmail(email: "a@example.com", emailVerified: false))
        XCTAssertFalse(AnonSessionPolicy.canSendVerifiedEmail(email: "", emailVerified: true))
        XCTAssertEqual(AnonSessionPolicy.extractVerifiedEmail(email: "a@example.com", emailVerified: true), "a@example.com")
        XCTAssertNil(AnonSessionPolicy.extractVerifiedEmail(email: "a@example.com", emailVerified: nil))

        XCTAssertTrue(AnonSessionPolicy.isCanonicalPrincipalId("prn_abc"))
        XCTAssertFalse(AnonSessionPolicy.isCanonicalPrincipalId("prn_"))
        XCTAssertFalse(AnonSessionPolicy.isCanonicalPrincipalId("usr_abc"))
        XCTAssertFalse(AnonSessionPolicy.isCanonicalPrincipalId(nil))

        XCTAssertEqual(
            AnonSessionPolicy.resolveAuthenticatedPrincipalId(
                externalId: "prn_ext",
                resolvedLinkId: "prn_link",
                providerUserId: "usr_1"
            ),
            "prn_ext"
        )
        XCTAssertEqual(
            AnonSessionPolicy.resolveAuthenticatedPrincipalId(
                externalId: "legacy_ext",
                resolvedLinkId: "prn_link",
                providerUserId: "usr_1"
            ),
            "prn_link"
        )
        XCTAssertEqual(
            AnonSessionPolicy.resolveAuthenticatedPrincipalId(
                externalId: "legacy_ext",
                resolvedLinkId: nil,
                providerUserId: "usr_1"
            ),
            "usr_1"
        )
    }

    func testProofOfWorkSolveAndValidation() throws {
        XCTAssertEqual(ProofOfWork.countLeadingZeroBits(Data([0x00, 0x00, 0x10])), 19)
        XCTAssertEqual(ProofOfWork.countLeadingZeroBits(Data([0x00, 0x00])), 16)

        let challenge = "chal_swift_test_v1"
        let difficulty = 10
        let nonce = try ProofOfWork.solveChallenge(challenge, difficulty: difficulty, maxIterations: 1_000_000, startNonce: 5)
        let nonceInt = try XCTUnwrap(Int(nonce))
        XCTAssertGreaterThanOrEqual(nonceInt, 5)

        let digest = SHA256.hash(data: Data("\(challenge):\(nonce)".utf8))
        XCTAssertGreaterThanOrEqual(ProofOfWork.countLeadingZeroBits(digest), difficulty)

        XCTAssertThrowsError(try ProofOfWork.solveChallenge(challenge, difficulty: 0)) { error in
            let err = error as? AnonSessionError
            XCTAssertEqual(err?.code, "invalid_pow_difficulty")
        }
        XCTAssertThrowsError(try ProofOfWork.solveChallenge(challenge, difficulty: 33)) { error in
            let err = error as? AnonSessionError
            XCTAssertEqual(err?.code, "invalid_pow_difficulty")
        }
        XCTAssertThrowsError(try ProofOfWork.solveChallenge(challenge, difficulty: 24, maxIterations: 1)) { error in
            let err = error as? AnonSessionError
            XCTAssertEqual(err?.code, "pow_exhausted")
        }
    }
}
