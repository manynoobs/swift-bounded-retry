# swift-bounded-retry

![Swift 5.9+](https://img.shields.io/badge/Swift-5.9%2B-orange.svg)
![Platform macOS 13+](https://img.shields.io/badge/Platform-macOS%2013%2B-blue.svg)
![License MIT](https://img.shields.io/badge/License-MIT-green.svg)

Deterministic, fail-closed resilience primitives for Swift applications on macOS: bounded retry execution with privacy-preserving failure classification, Ed25519-signed readiness gating with epoch invalidation, and symlink-safe disk space preflight checks.

## Why This Exists

Client-side resilience code often fails in subtle ways: unbounded retry loops amplify upstream outages, error logs leak request URLs or credentials, readiness checks trust stale cached flags across network transitions, and disk checks follow untrusted symlinks. `SwiftBoundedRetry` packages three self-contained primitives designed to fail closed under adverse conditions.

## Architecture

```mermaid
stateDiagram-v2
    [*] --> Preflight
    Preflight --> Blocked : "Unsafe Path or Insufficient Space"
    Preflight --> Retrying : "Disk Check Passed"

    state Retrying {
        [*] --> Execute
        Execute --> Backoff : "Transient Error and Retry-After <= Ceiling"
        Backoff --> Execute : "max(scheduledDelay, retryAfter)"
        Execute --> Succeeded : "Valid Response"
        Execute --> Failed : "Non-Transient, Cancelled, or Exhausted"
    }

    Succeeded --> ReadinessGate : "Submit In-Memory Evidence"
    state ReadinessGate {
        [*] --> Evaluating
        Evaluating --> Ready : "Signed Policy + Fresh Epoch + Healthy Subsystems"
        Evaluating --> Blocked : "Stale, Wrong Epoch, or Clock Regression"
        Evaluating --> Suspended : "Permission Revoked"
        Suspended --> Evaluating : "permissionsRestored() + Epoch Rotation"
    }
```

## Quick Start

Add the package to `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/<owner>/swift-bounded-retry.git", from: "1.0.0")
]
```

### Bounded Retry with `BackoffPolicy` and `ServiceFailure`

```swift
import Foundation
import SwiftBoundedRetry

let payload: Data = try await BoundedRetry.run(
    policy: BackoffPolicy(delays: [2, 5, 15], maximumRetryAfter: 60)
) {
    let (data, response) = try await URLSession.shared.data(from: endpointURL)
    if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
        throw ServiceFailure(http: http)
    }
    return data
}
```

### Signed Policy `ReadinessGate`

```swift
import CryptoKit
import SwiftBoundedRetry

let gate = try ReadinessGate(
    signedPolicy: signedPolicy,
    trustedPublicKey: publicKeyBytes,
    mandatoryCheckIDs: ["identity", "transport"],
    configurationRevision: 1,
    nowContinuousSeconds: ContinuousClock.now.durationToSeconds()
)

let evidence = [
    ReadinessEvidence(
        id: "identity",
        source: "inventory-verifier",
        status: .passed,
        context: gate.context,
        measuredAtContinuousSeconds: currentSeconds
    ),
    ReadinessEvidence(
        id: "transport",
        source: "transport-probe",
        status: .passed,
        context: gate.context,
        measuredAtContinuousSeconds: currentSeconds
    )
]

let assessment = gate.assess(
    evidence,
    nowContinuousSeconds: currentSeconds,
    subsystemHealth: ["scheduler": true]
)
```

### Symlink-Safe `DiskSpacePreflight`

```swift
import Foundation
import SwiftBoundedRetry

try DiskSpacePreflight.require(
    destination: artifactURL,
    minimumBytes: DiskSpacePreflight.standardMinimumBytes
)
```

## API Summary

| Type | Responsibility | Key Guarantees |
| --- | --- | --- |
| `ServiceFailure` | Privacy-preserving error classification | Strips request URLs, response bodies, and raw error strings; parses integer and HTTP-date `Retry-After` headers. |
| `BackoffPolicy` | Retry schedule and ceiling configuration | Bounds attempt counts (`delays.count`) and caps honored `Retry-After` values (`maximumRetryAfter`). |
| `BoundedRetry` | Cancellation-safe async retry executor | Immediately propagates `CancellationError` / `NSURLErrorCancelled`; aborts on non-transient errors or excessive `Retry-After`. |
| `ReadinessGate` | Fail-closed readiness aggregator | Verifies Ed25519 signatures over strict JSON schemas; rotates opaque UUID epochs on invalidation; latches `.blocked` on clock regression; rejects non-`Codable` external forgery. |
| `DiskSpacePreflight` | Pre-download / pre-staging capacity gate | Walks ancestors from `/` with `lstat` and `access(..., R_OK \| X_OK)` to reject symlinks and unreadable parents; injectable `Inspector` for deterministic tests. |
| `PreflightCheck` | Uniform preflight contract | Exposes `name` and `CheckStatus` (`.passed`, `.blocked`, `.unknown`). |

## Verification

Run the test suite with Xcode installed on macOS:

```bash
swift test --parallel
```

Verified on Apple Swift 5.10 (`arm64-apple-darwin27.3.0`) via `swift build` and standalone test runner execution across all 14 unit tests (note: `swift test` requires full Xcode for `XCTest`; on CommandLineTools-only hosts, tests were compiled directly against the built module):

```text
Build complete! (1.66s)
PASS: BoundedRetryTests.testServiceFailureClassifiesHTTPStatusesAndRetryAfter
PASS: BoundedRetryTests.testServiceFailureClassifiesNSURLErrorsWithoutLeakingRawError
PASS: BoundedRetryTests.testBoundedRetrySucceedsAfterTransientFailuresWithRecordedDelays
PASS: BoundedRetryTests.testBoundedRetryAbortsImmediatelyOnNonTransientFailure
PASS: BoundedRetryTests.testBoundedRetryHonorsRetryAfterUpToCeilingAndAbortsAboveCeiling
PASS: BoundedRetryTests.testBoundedRetryPropagatesCancellationWithoutRetrying
PASS: ReadinessGateTests.testRejectsInvalidSignatureAndUnknownFields
PASS: ReadinessGateTests.testRejectsMissingMandatoryChecksAndExcessiveAge
PASS: ReadinessGateTests.testReadyAssessmentAndCoverageEnforcement
PASS: ReadinessGateTests.testEpochInvalidationStalenessAndPermissionRevocation
PASS: ReadinessGateTests.testClockRegressionLatchesBlockedState
PASS: DiskSpacePreflightTests.testInspectorPassesAndBlocksDeterministically
PASS: DiskSpacePreflightTests.testRejectsSymlinkedAncestorDirectory
PASS: DiskSpacePreflightTests.testRejectsNonFileURLAndUnavailableCapacity
ALL 14 SWIFT-BOUNDED-RETRY TESTS PASSED
```

## License

MIT License. Copyright (c) 2026 Raymond.
