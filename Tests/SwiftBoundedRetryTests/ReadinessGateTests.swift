import CryptoKit
import Foundation
import XCTest
@testable import SwiftBoundedRetry

final class ReadinessGateTests: XCTestCase {
    private func makeSignedPolicy(
        rules: [ReadinessRule],
        revision: UInt64 = 1,
        schema: Int = 1,
        signingKey: Curve25519.Signing.PrivateKey = Curve25519.Signing.PrivateKey()
    ) throws -> (SignedReadinessPolicy, Data, Curve25519.Signing.PrivateKey) {
        let policy = ReadinessPolicy(schema: schema, revision: revision, rules: rules)
        let payload = try JSONEncoder().encode(policy)
        let signature = try signingKey.signature(for: payload)
        return (
            SignedReadinessPolicy(payload: payload, signature: signature),
            signingKey.publicKey.rawRepresentation,
            signingKey
        )
    }

    private func standardRules() -> [ReadinessRule] {
        [
            ReadinessRule(id: "identity", source: "inventory-verifier", required: true, maximumAgeSeconds: 60),
            ReadinessRule(id: "transport", source: "transport-probe", required: true, maximumAgeSeconds: 30),
            ReadinessRule(id: "diagnostic", source: "diag-probe", required: false, maximumAgeSeconds: 60)
        ]
    }

    func testRejectsInvalidSignatureAndUnknownFields() throws {
        let (signed, _, _) = try makeSignedPolicy(rules: standardRules())
        let wrongKey = Curve25519.Signing.PrivateKey()

        XCTAssertThrowsError(
            try ReadinessGate(
                signedPolicy: signed,
                trustedPublicKey: wrongKey.publicKey.rawRepresentation,
                mandatoryCheckIDs: ["identity", "transport"],
                configurationRevision: 1,
                nowContinuousSeconds: 100
            )
        ) { error in
            XCTAssertEqual(error as? ReadinessGateError, .invalidSignature)
        }

        let signingKey = Curve25519.Signing.PrivateKey()
        let extendedPayload = Data("""
        {
          "schema": 1,
          "revision": 1,
          "extraField": true,
          "rules": [
            {"id": "identity", "source": "inventory-verifier", "required": true, "maximumAgeSeconds": 60}
          ]
        }
        """.utf8)
        let extendedSigned = SignedReadinessPolicy(
            payload: extendedPayload,
            signature: try signingKey.signature(for: extendedPayload)
        )

        XCTAssertThrowsError(
            try ReadinessGate(
                signedPolicy: extendedSigned,
                trustedPublicKey: signingKey.publicKey.rawRepresentation,
                configurationRevision: 1,
                nowContinuousSeconds: 100
            )
        ) { error in
            XCTAssertEqual(error as? ReadinessGateError, .malformedPolicy)
        }
    }

    func testRejectsMissingMandatoryChecksAndExcessiveAge() throws {
        let (missingMandatory, key1, _) = try makeSignedPolicy(rules: [
            ReadinessRule(id: "identity", source: "inventory-verifier", required: true, maximumAgeSeconds: 60)
        ])
        XCTAssertThrowsError(
            try ReadinessGate(
                signedPolicy: missingMandatory,
                trustedPublicKey: key1,
                mandatoryCheckIDs: ["identity", "transport"],
                configurationRevision: 1,
                nowContinuousSeconds: 100
            )
        ) { error in
            XCTAssertEqual(error as? ReadinessGateError, .unsupportedPolicy)
        }

        let (excessiveAge, key2, _) = try makeSignedPolicy(rules: [
            ReadinessRule(id: "identity", source: "inventory-verifier", required: true, maximumAgeSeconds: 301)
        ])
        XCTAssertThrowsError(
            try ReadinessGate(
                signedPolicy: excessiveAge,
                trustedPublicKey: key2,
                mandatoryCheckIDs: ["identity"],
                maximumAllowedAgeSeconds: 300,
                configurationRevision: 1,
                nowContinuousSeconds: 100
            )
        ) { error in
            XCTAssertEqual(error as? ReadinessGateError, .unsupportedPolicy)
        }
    }

    func testReadyAssessmentAndCoverageEnforcement() throws {
        let (signed, publicKey, _) = try makeSignedPolicy(rules: standardRules())
        let gate = try ReadinessGate(
            signedPolicy: signed,
            trustedPublicKey: publicKey,
            mandatoryCheckIDs: ["identity", "transport"],
            coverageCheckIDs: ["identity"],
            expectedResourceInventory: ["worker-a", "worker-b"],
            configurationRevision: 7,
            nowContinuousSeconds: 100
        )

        let incompleteEvidence = [
            ReadinessEvidence(
                id: "identity",
                source: "inventory-verifier",
                status: .passed,
                context: gate.context,
                measuredAtContinuousSeconds: 105,
                coveredResourceIDs: ["worker-a"]
            ),
            ReadinessEvidence(
                id: "transport",
                source: "transport-probe",
                status: .passed,
                context: gate.context,
                measuredAtContinuousSeconds: 105
            )
        ]

        let blocked = gate.assess(incompleteEvidence, nowContinuousSeconds: 110)
        XCTAssertEqual(blocked.state, .blocked)
        XCTAssertFalse(blocked.isReady)

        let completeEvidence = [
            ReadinessEvidence(
                id: "identity",
                source: "inventory-verifier",
                status: .passed,
                context: gate.context,
                measuredAtContinuousSeconds: 112,
                coveredResourceIDs: ["worker-a", "worker-b"]
            ),
            ReadinessEvidence(
                id: "transport",
                source: "transport-probe",
                status: .passed,
                context: gate.context,
                measuredAtContinuousSeconds: 112
            )
        ]

        let ready = gate.assess(
            completeEvidence,
            nowContinuousSeconds: 115,
            subsystemHealth: ["scheduler": true, "storage": true]
        )
        XCTAssertEqual(ready.state, .ready)
        XCTAssertTrue(ready.isReady)
        XCTAssertTrue(ready.reasons.isEmpty)

        let unhealthy = gate.assess(
            completeEvidence,
            nowContinuousSeconds: 116,
            subsystemHealth: ["scheduler": false]
        )
        XCTAssertEqual(unhealthy.state, .blocked)
        XCTAssertTrue(unhealthy.reasons.contains("Subsystem unhealthy: scheduler"))
    }

    func testEpochInvalidationStalenessAndPermissionRevocation() throws {
        let (signed, publicKey, _) = try makeSignedPolicy(rules: standardRules())
        let gate = try ReadinessGate(
            signedPolicy: signed,
            trustedPublicKey: publicKey,
            mandatoryCheckIDs: ["identity", "transport"],
            configurationRevision: 1,
            nowContinuousSeconds: 100
        )

        let oldContext = gate.context
        let staleEvidence = [
            ReadinessEvidence(
                id: "identity",
                source: "inventory-verifier",
                status: .passed,
                context: oldContext,
                measuredAtContinuousSeconds: 101
            ),
            ReadinessEvidence(
                id: "transport",
                source: "transport-probe",
                status: .passed,
                context: oldContext,
                measuredAtContinuousSeconds: 101
            )
        ]

        // Transport is stale at t=140 (> 30s)
        let staleResult = gate.assess(staleEvidence, nowContinuousSeconds: 140)
        XCTAssertEqual(staleResult.state, .blocked)

        // Invalidation rotates epoch, rejecting evidence bound to oldContext
        gate.invalidate(.network)
        XCTAssertNotEqual(gate.context, oldContext)
        let staleEpochResult = gate.assess(staleEvidence, nowContinuousSeconds: 141)
        XCTAssertEqual(staleEpochResult.state, .blocked)

        // Permission revocation enters .suspended until restored
        gate.invalidate(.permissionRevoked)
        let suspended = gate.assess([], nowContinuousSeconds: 142)
        XCTAssertEqual(suspended.state, .suspended)

        gate.permissionsRestored()
        let freshEvidence = [
            ReadinessEvidence(
                id: "identity",
                source: "inventory-verifier",
                status: .passed,
                context: gate.context,
                measuredAtContinuousSeconds: 145
            ),
            ReadinessEvidence(
                id: "transport",
                source: "transport-probe",
                status: .passed,
                context: gate.context,
                measuredAtContinuousSeconds: 145
            )
        ]
        let restored = gate.assess(freshEvidence, nowContinuousSeconds: 146)
        XCTAssertEqual(restored.state, .ready)
    }

    func testClockRegressionLatchesBlockedState() throws {
        let (signed, publicKey, _) = try makeSignedPolicy(rules: standardRules())
        let gate = try ReadinessGate(
            signedPolicy: signed,
            trustedPublicKey: publicKey,
            mandatoryCheckIDs: ["identity", "transport"],
            configurationRevision: 1,
            nowContinuousSeconds: 200
        )

        let regression = gate.assess([], nowContinuousSeconds: 199)
        XCTAssertEqual(regression.state, .blocked)

        // Once latched, even a later monotonic timestamp remains blocked.
        let evidence = [
            ReadinessEvidence(
                id: "identity",
                source: "inventory-verifier",
                status: .passed,
                context: gate.context,
                measuredAtContinuousSeconds: 205
            ),
            ReadinessEvidence(
                id: "transport",
                source: "transport-probe",
                status: .passed,
                context: gate.context,
                measuredAtContinuousSeconds: 205
            )
        ]
        let stillBlocked = gate.assess(evidence, nowContinuousSeconds: 210)
        XCTAssertEqual(stillBlocked.state, .blocked)
    }
}
