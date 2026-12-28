import CryptoKit
import Foundation

/// Identifies a readiness check rule within a signed policy.
public struct ReadinessCheckID: RawRepresentable, Hashable, Codable, Sendable, ExpressibleByStringLiteral {
    public let rawValue: String

    public init(rawValue: String) {
        self.rawValue = rawValue
    }

    public init(stringLiteral value: String) {
        self.rawValue = value
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        guard !raw.isEmpty else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "ReadinessCheckID must not be empty.")
        }
        self.rawValue = raw
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

/// Names a trusted in-process evidence producer responsibility.
public struct ReadinessSource: RawRepresentable, Hashable, Codable, Sendable, ExpressibleByStringLiteral {
    public let rawValue: String

    public init(rawValue: String) {
        self.rawValue = rawValue
    }

    public init(stringLiteral value: String) {
        self.rawValue = value
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        guard !raw.isEmpty else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "ReadinessSource must not be empty.")
        }
        self.rawValue = raw
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

/// A single verification rule inside a signed `ReadinessPolicy`.
public struct ReadinessRule: Codable, Equatable, Sendable {
    public var id: ReadinessCheckID
    public var source: ReadinessSource
    public var required: Bool
    public var maximumAgeSeconds: Double

    public init(id: ReadinessCheckID, source: ReadinessSource, required: Bool, maximumAgeSeconds: Double) {
        self.id = id
        self.source = source
        self.required = required
        self.maximumAgeSeconds = maximumAgeSeconds
    }
}

/// Signed policy payload governing readiness rules and freshness ceilings.
public struct ReadinessPolicy: Codable, Equatable, Sendable {
    public var schema: Int
    public var revision: UInt64
    public var rules: [ReadinessRule]

    public init(schema: Int = 1, revision: UInt64, rules: [ReadinessRule]) {
        self.schema = schema
        self.revision = revision
        self.rules = rules
    }
}

/// Raw JSON payload paired with its Ed25519 signature.
///
/// The signature covers `payload` verbatim; never decode and re-encode before verifying.
public struct SignedReadinessPolicy: Sendable {
    public let payload: Data
    public let signature: Data

    public init(payload: Data, signature: Data) {
        self.payload = payload
        self.signature = signature
    }
}

public enum ReadinessGateError: Error, LocalizedError, Equatable, Sendable {
    case invalidSignature
    case malformedPolicy
    case unsupportedPolicy

    public var errorDescription: String? {
        switch self {
        case .invalidSignature:
            return "Readiness policy signature failed Ed25519 verification."
        case .malformedPolicy:
            return "Readiness policy contains malformed JSON or unexpected schema keys."
        case .unsupportedPolicy:
            return "Readiness policy failed semantic or constraint validation."
        }
    }
}

/// Opaque epoch and configuration revision bound to every piece of evidence.
public struct ReadinessContext: Equatable, Sendable {
    public let activationEpoch: UUID
    public let configurationRevision: UInt64

    public init(activationEpoch: UUID, configurationRevision: UInt64) {
        self.activationEpoch = activationEpoch
        self.configurationRevision = configurationRevision
    }
}

public enum ReadinessEvidenceStatus: String, Sendable, Equatable {
    case passed
    case failed
    case unknown
}

/// In-memory attestation accepted only from trusted in-process producer adapters.
///
/// Deliberately non-`Codable` so serialized external inputs cannot forge evidence.
public struct ReadinessEvidence: Sendable {
    public let id: ReadinessCheckID
    public let source: ReadinessSource
    public let status: ReadinessEvidenceStatus
    public let context: ReadinessContext
    public let measuredAtContinuousSeconds: Double
    public let coveredResourceIDs: Set<String>

    public init(
        id: ReadinessCheckID,
        source: ReadinessSource,
        status: ReadinessEvidenceStatus,
        context: ReadinessContext,
        measuredAtContinuousSeconds: Double,
        coveredResourceIDs: Set<String> = []
    ) {
        self.id = id
        self.source = source
        self.status = status
        self.context = context
        self.measuredAtContinuousSeconds = measuredAtContinuousSeconds
        self.coveredResourceIDs = coveredResourceIDs
    }
}

public enum ReadinessState: String, Sendable, Equatable {
    case ready
    case blocked
    case suspended
}

public struct ReadinessAssessment: Equatable, Sendable {
    public let state: ReadinessState
    public let reasons: [String]
    public var isReady: Bool { state == .ready }

    public init(state: ReadinessState, reasons: [String]) {
        self.state = state
        self.reasons = reasons
    }
}

public enum ReadinessInvalidation: Sendable, Equatable {
    case network
    case wake
    case version
    case configuration
    case transport
    case permissionRevoked
}

/// Pure, fail-closed readiness aggregator backed by Ed25519-signed policy rules,
/// opaque activation epochs, monotonic clock regression detection, and provenance checks.
///
/// Callers must serialize access on a single actor or executor.
public final class ReadinessGate {
    public let policy: ReadinessPolicy
    public private(set) var context: ReadinessContext

    private let expectedResourceInventory: Set<String>
    private let coverageCheckIDs: Set<ReadinessCheckID>
    private var epochStart: Double
    private var lastNow: Double
    private var permissionRevoked = false
    private var clockInvalid = false

    public init(
        signedPolicy: SignedReadinessPolicy,
        trustedPublicKey: Data,
        mandatoryCheckIDs: Set<ReadinessCheckID> = [],
        coverageCheckIDs: Set<ReadinessCheckID> = [],
        expectedResourceInventory: Set<String> = [],
        maximumAllowedAgeSeconds: Double = 300,
        configurationRevision: UInt64,
        nowContinuousSeconds: Double
    ) throws {
        guard let key = try? Curve25519.Signing.PublicKey(rawRepresentation: trustedPublicKey),
              key.isValidSignature(signedPolicy.signature, for: signedPolicy.payload) else {
            throw ReadinessGateError.invalidSignature
        }

        // Reject unknown fields as well as unknown types to block unreviewed schema extensions.
        guard let object = try? JSONSerialization.jsonObject(with: signedPolicy.payload) as? [String: Any],
              Set(object.keys) == Set(["schema", "revision", "rules"]),
              let rawRules = object["rules"] as? [[String: Any]],
              rawRules.allSatisfy({ Set($0.keys) == Set(["id", "source", "required", "maximumAgeSeconds"]) }),
              let decoded = try? JSONDecoder().decode(ReadinessPolicy.self, from: signedPolicy.payload) else {
            throw ReadinessGateError.malformedPolicy
        }

        let ruleIDs = Set(decoded.rules.map(\.id))
        guard decoded.schema == 1,
              decoded.revision > 0,
              !decoded.rules.isEmpty,
              ruleIDs.count == decoded.rules.count,
              ruleIDs.isSuperset(of: mandatoryCheckIDs),
              maximumAllowedAgeSeconds.isFinite,
              maximumAllowedAgeSeconds > 0,
              decoded.rules.allSatisfy({
                  (!mandatoryCheckIDs.contains($0.id) || $0.required) &&
                  $0.maximumAgeSeconds.isFinite &&
                  $0.maximumAgeSeconds > 0 &&
                  $0.maximumAgeSeconds <= maximumAllowedAgeSeconds
              }),
              nowContinuousSeconds.isFinite,
              nowContinuousSeconds >= 0,
              expectedResourceInventory.allSatisfy({ !$0.isEmpty }),
              coverageCheckIDs.isEmpty || !expectedResourceInventory.isEmpty else {
            throw ReadinessGateError.unsupportedPolicy
        }

        self.policy = decoded
        self.expectedResourceInventory = expectedResourceInventory
        self.coverageCheckIDs = coverageCheckIDs
        self.context = ReadinessContext(activationEpoch: UUID(), configurationRevision: configurationRevision)
        self.epochStart = nowContinuousSeconds
        self.lastNow = nowContinuousSeconds
    }

    /// Rotates the opaque epoch on any topology, configuration, or lifecycle change.
    public func invalidate(_ event: ReadinessInvalidation, configurationRevision: UInt64? = nil) {
        if case .permissionRevoked = event {
            permissionRevoked = true
        }
        rotate(revision: configurationRevision ?? context.configurationRevision)
    }

    /// Clears a prior permission revocation and forces fresh post-restoration evidence.
    public func permissionsRestored() {
        permissionRevoked = false
        rotate(revision: context.configurationRevision)
    }

    private func rotate(revision: UInt64) {
        context = ReadinessContext(activationEpoch: UUID(), configurationRevision: revision)
        epochStart = lastNow
    }

    /// Evaluates current runtime preconditions and in-memory evidence against the signed policy.
    public func assess(
        _ evidence: [ReadinessEvidence],
        nowContinuousSeconds now: Double,
        subsystemHealth: [String: Bool] = [:]
    ) -> ReadinessAssessment {
        guard !permissionRevoked else {
            return ReadinessAssessment(
                state: .suspended,
                reasons: ["Required system permission was revoked."]
            )
        }
        guard now.isFinite, now >= lastNow, !clockInvalid else {
            clockInvalid = true
            rotate(revision: context.configurationRevision)
            return ReadinessAssessment(
                state: .blocked,
                reasons: ["Monotonic clock regression detected; recreate gate with a fresh activation."]
            )
        }
        lastNow = now

        var reasons: [String] = []
        for name in subsystemHealth.keys.sorted() where subsystemHealth[name] == false {
            reasons.append("Subsystem unhealthy: \(name)")
        }

        let rules = Dictionary(uniqueKeysWithValues: policy.rules.map { ($0.id, $0) })
        var seen = Set<ReadinessCheckID>()

        for item in evidence {
            guard seen.insert(item.id).inserted else {
                reasons.append("Duplicate evidence: \(item.id.rawValue)")
                continue
            }
            guard let rule = rules[item.id] else {
                reasons.append("Evidence absent from policy: \(item.id.rawValue)")
                continue
            }
            // Reject invalid provenance, stale timestamps, or mismatched epochs even for optional checks.
            guard item.source == rule.source,
                  item.context == context,
                  item.measuredAtContinuousSeconds.isFinite,
                  item.measuredAtContinuousSeconds >= epochStart,
                  item.measuredAtContinuousSeconds <= now,
                  now - item.measuredAtContinuousSeconds <= rule.maximumAgeSeconds else {
                reasons.append("Invalid or stale evidence: \(item.id.rawValue)")
                continue
            }
            if coverageCheckIDs.contains(item.id), item.coveredResourceIDs != expectedResourceInventory {
                reasons.append("Incomplete resource coverage: \(item.id.rawValue)")
            }
            if rule.required, item.status != .passed {
                reasons.append("Required evidence not passed: \(item.id.rawValue)")
            }
        }

        for rule in policy.rules where rule.required && !seen.contains(rule.id) {
            reasons.append("Missing required evidence: \(rule.id.rawValue)")
        }

        return ReadinessAssessment(state: reasons.isEmpty ? .ready : .blocked, reasons: reasons)
    }
}
