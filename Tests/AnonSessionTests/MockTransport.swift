import AnonSession
import Crypto
import _CryptoExtras
import Foundation
import XCTest

actor MockHTTPTransport: AnonSessionHTTPTransport {
    typealias Handler = @Sendable (AnonSessionHTTPRequest, Int) async throws -> AnonSessionHTTPResponse

    private var handler: Handler
    private var requests: [AnonSessionHTTPRequest] = []

    init(handler: @escaping Handler) {
        self.handler = handler
    }

    func setHandler(_ handler: @escaping Handler) {
        self.handler = handler
    }

    func send(_ request: AnonSessionHTTPRequest) async throws -> AnonSessionHTTPResponse {
        let index = requests.count
        requests.append(request)
        return try await handler(request, index)
    }

    func recordedRequests() -> [AnonSessionHTTPRequest] {
        requests
    }

    func requestCount() -> Int {
        requests.count
    }

    static func jsonResponse(
        statusCode: Int = 200,
        headers: [String: String] = ["Content-Type": "application/json"],
        setCookieHeaders: [String] = [],
        object: JSONObject
    ) -> AnonSessionHTTPResponse {
        let data = (try? JSONEncoder().encode(JSONValue.object(object))) ?? Data()
        return AnonSessionHTTPResponse(
            statusCode: statusCode,
            headers: headers,
            setCookieHeaders: setCookieHeaders,
            body: data
        )
    }

    static func encodableResponse<T: Encodable>(
        statusCode: Int = 200,
        headers: [String: String] = ["Content-Type": "application/json"],
        setCookieHeaders: [String] = [],
        value: T
    ) -> AnonSessionHTTPResponse {
        let data = (try? JSONEncoder().encode(value)) ?? Data()
        return AnonSessionHTTPResponse(
            statusCode: statusCode,
            headers: headers,
            setCookieHeaders: setCookieHeaders,
            body: data
        )
    }

    static func errorResponse(
        statusCode: Int,
        code: String,
        message: String,
        headers: [String: String] = ["Content-Type": "application/json"]
    ) -> AnonSessionHTTPResponse {
        jsonResponse(
            statusCode: statusCode,
            headers: headers,
            object: [
                "error": .object([
                    "code": .string(code),
                    "message": .string(message),
                ]),
            ]
        )
    }
}

final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var currentMs: Int64

    init(initialMs: Int64 = 1_700_000_000_000) {
        self.currentMs = initialMs
    }

    func nowMs() -> Int64 {
        lock.lock()
        defer { lock.unlock() }
        return currentMs
    }

    func nowSec() -> Int64 {
        nowMs() / 1_000
    }

    func advance(ms: Int64) {
        lock.lock()
        currentMs += ms
        lock.unlock()
    }
}

struct ES256TestKeyPair: Sendable {
    let kid: String
    let privateKey: P256.Signing.PrivateKey
    let jwk: JwkKey

    init(kid: String, jwkAlg: String? = "ES256") {
        self.kid = kid
        let key = P256.Signing.PrivateKey()
        self.privateKey = key
        let rawPub = key.publicKey.rawRepresentation
        let x = Base64URL.encode(rawPub.prefix(32))
        let y = Base64URL.encode(rawPub.suffix(32))
        self.jwk = JwkKey(
            kty: "EC",
            kid: kid,
            alg: jwkAlg,
            use: "sig",
            crv: "P-256",
            x: x,
            y: y
        )
    }

    func signJWT(
        payload: JSONObject,
        headerAlg: String = "ES256",
        headerKid: String? = nil
    ) throws -> String {
        let header: JSONObject = [
            "alg": .string(headerAlg),
            "typ": .string("JWT"),
            "kid": .string(headerKid ?? kid),
        ]
        let encoder = JSONEncoder()
        let headerSeg = Base64URL.encode(try encoder.encode(JSONValue.object(header)))
        let payloadSeg = Base64URL.encode(try encoder.encode(JSONValue.object(payload)))
        let signingInput = Data("\(headerSeg).\(payloadSeg)".utf8)
        let signature = try privateKey.signature(for: signingInput)
        let sigSeg = Base64URL.encode(signature.rawRepresentation)
        return "\(headerSeg).\(payloadSeg).\(sigSeg)"
    }
}

struct RS256TestKeyPair: Sendable {
    let kid: String
    let privateKey: _RSA.Signing.PrivateKey
    let jwk: JwkKey

    init(kid: String, jwkAlg: String? = "RS256") throws {
        self.kid = kid
        let key = try _RSA.Signing.PrivateKey(keySize: .bits2048)
        self.privateKey = key
        let primitives = try key.publicKey.getKeyPrimitives()
        self.jwk = JwkKey(
            kty: "RSA",
            kid: kid,
            alg: jwkAlg,
            use: "sig",
            n: Base64URL.encode(primitives.modulus),
            e: Base64URL.encode(primitives.publicExponent)
        )
    }

    func signJWT(
        payload: JSONObject,
        headerAlg: String = "RS256",
        headerKid: String? = nil
    ) throws -> String {
        let header: JSONObject = [
            "alg": .string(headerAlg),
            "typ": .string("JWT"),
            "kid": .string(headerKid ?? kid),
        ]
        let encoder = JSONEncoder()
        let headerSeg = Base64URL.encode(try encoder.encode(JSONValue.object(header)))
        let payloadSeg = Base64URL.encode(try encoder.encode(JSONValue.object(payload)))
        let signingInput = Data("\(headerSeg).\(payloadSeg)".utf8)
        let digest = SHA256.hash(data: signingInput)
        let signature = try privateKey.signature(for: digest, padding: .insecurePKCS1v1_5)
        let sigSeg = Base64URL.encode(signature.rawRepresentation)
        return "\(headerSeg).\(payloadSeg).\(sigSeg)"
    }
}

enum TestJWTBuilder {
    static func buildToken(
        header: JSONObject,
        payload: JSONObject,
        signature: Data = Data([0x01, 0x02, 0x03, 0x04])
    ) throws -> String {
        let encoder = JSONEncoder()
        let headerSeg = Base64URL.encode(try encoder.encode(JSONValue.object(header)))
        let payloadSeg = Base64URL.encode(try encoder.encode(JSONValue.object(payload)))
        let sigSeg = Base64URL.encode(signature)
        return "\(headerSeg).\(payloadSeg).\(sigSeg)"
    }

    static func defaultAnonPayload(
        iss: String = "https://api.anonsession.com/v1/projects/prj_123",
        sub: String = "prn_01950000-0000-7000-8000-000000000001",
        aud: JSONValue = .string("prj_123"),
        iat: Int64 = 1_700_000_000,
        exp: Int64 = 1_700_000_900,
        nbf: Int64? = nil,
        jti: String = "tok_123",
        anon: Bool = true,
        sid: String = "rfs_123",
        ctx: JSONObject = ["plan": .string("guest")]
    ) -> JSONObject {
        var obj: JSONObject = [
            "iss": .string(iss),
            "sub": .string(sub),
            "aud": aud,
            "iat": .int(iat),
            "exp": .int(exp),
            "jti": .string(jti),
            "anon": .bool(anon),
            "sid": .string(sid),
            "ctx": .object(ctx),
        ]
        if let nbf = nbf {
            obj["nbf"] = .int(nbf)
        }
        return obj
    }

    static func decodeRequestJSON(_ request: AnonSessionHTTPRequest) throws -> JSONObject {
        let data = try XCTUnwrap(request.body)
        let decoded = try JSONDecoder().decode(JSONValue.self, from: data)
        return try XCTUnwrap(decoded.objectValue)
    }
}
