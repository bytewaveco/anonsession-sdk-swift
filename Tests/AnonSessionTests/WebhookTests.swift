import AnonSession
import Crypto
import Foundation
import XCTest

final class WebhookTests: XCTestCase {
    private func signWebhook(secret: String, timestamp: Int64, rawBody: String) -> String {
        let payload = Data("\(timestamp).\(rawBody)".utf8)
        let mac = HMAC<SHA256>.authenticationCode(for: payload, using: SymmetricKey(data: Data(secret.utf8)))
        let hex = mac.map { String(format: "%02x", $0) }.joined()
        return "t=\(timestamp),v1=\(hex)"
    }

    func testVerifyWebhookSignatureAndReplayWindow() {
        let secret = "whsec_test_secret_123"
        let body = #"{"principal_ids":["prn_1","prn_2"]}"#
        let ts: Int64 = 1_700_000_000
        let sig = signWebhook(secret: secret, timestamp: ts, rawBody: body)

        XCTAssertTrue(AnonSessionWebhook.verifyWebhookSignature(
            secret: secret,
            header: sig,
            rawBody: body,
            toleranceSec: 300,
            nowSec: ts + 300
        ))
        // Uppercase hex is accepted
        XCTAssertTrue(AnonSessionWebhook.verifyWebhookSignature(
            secret: secret,
            header: sig.replacingOccurrences(of: "v1=", with: "v1=").uppercased()
                .replacingOccurrences(of: "T=", with: "t=")
                .replacingOccurrences(of: "V1=", with: "v1="),
            rawBody: body,
            toleranceSec: 300,
            nowSec: ts
        ))
        // Replay window exceeded
        XCTAssertFalse(AnonSessionWebhook.verifyWebhookSignature(
            secret: secret,
            header: sig,
            rawBody: body,
            toleranceSec: 300,
            nowSec: ts + 301
        ))
        // Tampered body
        XCTAssertFalse(AnonSessionWebhook.verifyWebhookSignature(
            secret: secret,
            header: sig,
            rawBody: body + " ",
            toleranceSec: 300,
            nowSec: ts
        ))
        // Wrong secret
        XCTAssertFalse(AnonSessionWebhook.verifyWebhookSignature(
            secret: "whsec_wrong",
            header: sig,
            rawBody: body,
            toleranceSec: 300,
            nowSec: ts
        ))
    }

    func testVerifyAndHandleAllWebhookEventTypes() async throws {
        let secret = "whsec_test_secret_123"
        let ts: Int64 = 1_700_000_000

        // 1. principal.promoted
        let promotedBody = #"{"principal_id":"prn_1","provider":"workos","provider_user_id":"usr_1","context_json":"{\"tier\":\"trial\"}","should_write_external_id":true}"#
        let promotedHeaders = [
            "x-anonsession-signature": signWebhook(secret: secret, timestamp: ts, rawBody: promotedBody),
            "x-anonsession-event": "principal.promoted",
            "x-anonsession-delivery": "evt_1",
        ]

        let tracker = WebhookCallTracker()
        let promotedEvent = try await AnonSessionWebhook.handleWebhook(
            headers: promotedHeaders,
            rawBody: promotedBody,
            secret: secret,
            nowSec: ts,
            handlers: WebhookHandlers(
                onPromoted: { ev in await tracker.record("promoted:\(ev.principalId):\(ev.shouldWriteExternalId)") },
                onEvent: { ev in await tracker.record("any:\(ev.type.rawValue)") }
            )
        )
        XCTAssertEqual(promotedEvent.type, .promoted)
        XCTAssertEqual(promotedEvent.deliveryId, "evt_1")
        XCTAssertEqual(promotedEvent.promoted?.context["tier"], .string("trial"))

        // 2. principal.merged
        let mergedBody = #"{"principal_id":"prn_keep","merged_from_principal_id":"prn_guest","provider":"clerk","provider_user_id":"usr_2","context_json":"{}"}"#
        let mergedHeaders = [
            "X-AnonSession-Signature": signWebhook(secret: secret, timestamp: ts, rawBody: mergedBody),
            "X-AnonSession-Event": "principal.merged",
            "X-AnonSession-Delivery": "evt_2",
        ]
        let mergedEvent = try await AnonSessionWebhook.handleWebhook(
            headers: mergedHeaders,
            rawBody: mergedBody,
            secret: secret,
            nowSec: ts,
            handlers: WebhookHandlers(
                onMerged: { ev in await tracker.record("merged:\(ev.mergedFromPrincipalId)->\(ev.principalId)") },
                onEvent: { ev in await tracker.record("any:\(ev.type.rawValue)") }
            )
        )
        XCTAssertEqual(mergedEvent.merged?.mergedFromPrincipalId, "prn_guest")

        // 3. principal.expired
        let expiredBody = #"{"principal_ids":["prn_old_1","prn_old_2"]}"#
        let expiredHeaders = [
            "X-AnonSession-Signature": signWebhook(secret: secret, timestamp: ts, rawBody: expiredBody),
            "X-AnonSession-Event": "principal.expired",
        ]
        let expiredEvent = try await AnonSessionWebhook.handleWebhook(
            headers: expiredHeaders,
            rawBody: expiredBody,
            secret: secret,
            nowSec: ts,
            handlers: WebhookHandlers(
                onExpired: { ev in await tracker.record("expired:\(ev.principalIds.count)") }
            )
        )
        XCTAssertEqual(expiredEvent.expired?.principalIds, ["prn_old_1", "prn_old_2"])

        let calls = await tracker.calls()
        XCTAssertEqual(calls, [
            "promoted:prn_1:true",
            "any:principal.promoted",
            "merged:prn_guest->prn_keep",
            "any:principal.merged",
            "expired:2",
        ])

        // Invalid signature throws 401
        XCTAssertThrowsError(
            try AnonSessionWebhook.verifyWebhookRequest(
                headers: ["X-AnonSession-Signature": "bad", "X-AnonSession-Event": "principal.expired"],
                rawBody: expiredBody,
                secret: secret,
                nowSec: ts
            )
        ) { error in
            let err = error as? AnonSessionError
            XCTAssertEqual(err?.status, 401)
            XCTAssertEqual(err?.code, "invalid_webhook_signature")
        }

        // Unknown event throws 400
        let unknownHeaders = [
            "X-AnonSession-Signature": signWebhook(secret: secret, timestamp: ts, rawBody: expiredBody),
            "X-AnonSession-Event": "principal.unknown",
        ]
        XCTAssertThrowsError(
            try AnonSessionWebhook.verifyWebhookRequest(
                headers: unknownHeaders,
                rawBody: expiredBody,
                secret: secret,
                nowSec: ts
            )
        ) { error in
            let err = error as? AnonSessionError
            XCTAssertEqual(err?.status, 400)
            XCTAssertEqual(err?.code, "unknown_webhook_event")
        }
    }
}

private actor WebhookCallTracker {
    private var items: [String] = []

    func record(_ entry: String) {
        items.append(entry)
    }

    func calls() -> [String] {
        items
    }
}
