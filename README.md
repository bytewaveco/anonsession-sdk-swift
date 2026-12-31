# AnonSession Swift SDK

**Non-invasive anonymous sessions and progressive account upgrades for iOS, macOS, tvOS, watchOS, and Server-Side Swift (Vapor, Hummingbird, AWS Lambda).**

Keep WorkOS, Clerk, Auth0, Cognito, Sign in with Apple, custom auth, or zero auth at all.
Built with Swift 6 strict concurrency (`actor`-isolated caches and single-flight request coalescing), `swift-crypto` for cross-platform Apple + Linux cryptography (`ES256`, `RS256`, and pluggable RFC 9964 Post-Quantum `ML-DSA-44` / `ML-DSA-65`), and strict cookie isolation.

## Installation (Swift Package Manager)

Requires Swift 5.10+ (Swift 6 strict concurrency ready), macOS 13+, iOS 16+, tvOS 16+, watchOS 9+, or Linux.

```swift
dependencies: [
    .package(url: "https://github.com/bytewaveco/anonsession-sdk-swift.git", from: "0.3.2"),
]
```

Add `"AnonSession"` to your target dependencies.

## Client Quickstart (iOS / macOS / CLI / Agents)

`baseURL` defaults to `https://api.anonsession.com`.

```swift
import AnonSession

let client = AnonSessionClient(
    options: AnonSessionClientOptions(
        publishableKey: "pk_live_..."
    )
)

// Single-flight mint/refresh with automatic SHA-256 Proof-of-Work solving
let session = try await client.ensureSession()
print("Guest principal:", session.principalId)

// Hand off claiming to a browser tab (PKCE SHA-256)
let handoff = try await client.startHandoff()
print("Open https://yourapp.com/claim?code=\(handoff.claimCode)")

if let outcome = try await client.waitForHandoff(handoff) {
    print("Claimed principal:", outcome.principalId, "outcome:", outcome.outcome)
}
```

## Server Quickstart (Vapor / Hummingbird / Linux)

```swift
import AnonSession

let anon = AnonSessionServer(
    options: AnonSessionServerOptions(
        projectId: "prj_...",
        secretKey: "sk_live_...",
        webhookSecret: "whsec_...",
        onMerge: { event in
            // Re-parent guest rows from event.fromPrincipalId -> event.toPrincipalId
        }
    )
)

// 1. Standalone zero-hop local JWT verification
if let guest = await anon.verifyHeaders(requestHeaders) {
    print("Verified guest:", guest.principalId)
}

// 2. Unified session resolution with your existing auth stack
let actor = try await anon.resolve(
    headers: requestHeaders,
    authenticatedUser: AuthenticatedUserInput(
        provider: "workos",
        userId: user.id,
        externalId: user.externalId, // skips /v1/principals/resolve when prefixed with prn_
        email: user.email,
        emailVerified: user.emailVerified
    )
)

// 3. Atomic account-upgrade claim (redirect, embedded, handoff, or deferred)
let claim = try await anon.claim(
    headers: requestHeaders,
    options: ClaimOptions(
        provider: "workos",
        userId: user.id,
        email: user.email,
        emailVerified: user.emailVerified,
        state: oauthState
    )
)
```

## Webhooks

Verify signed `X-AnonSession-Signature` webhooks using constant-time HMAC-SHA256:

```swift
try await anon.handleWebhook(
    headers: requestHeaders,
    rawBody: rawBodyData,
    handlers: WebhookHandlers(
        onPromoted: { event in
            print("Promoted:", event.principalId)
        },
        onMerged: { event in
            print("Merged:", event.mergedFromPrincipalId, "->", event.principalId)
        },
        onExpired: { event in
            print("Expired:", event.principalIds)
        }
    )
)
```

## Development

```sh
cd sdks/swift
swift build
swift test
```

## License

MIT — see [LICENSE](LICENSE).
