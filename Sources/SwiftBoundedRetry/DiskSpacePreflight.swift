import Darwin
import Foundation

public enum CheckStatus: String, Sendable, Equatable {
    case passed
    case blocked
    case unknown
}

/// Generic preflight check contract for gating downloads, staging, or migrations.
public protocol PreflightCheck: Sendable {
    var name: String { get }
    func evaluate() -> CheckStatus
}

/// Conservative working-space checks before downloading or staging large artifacts.
///
/// Walks the destination path from `/` using `lstat` to reject symlinked parents,
/// unreadable components, or non-directory ancestors even when the leaf path does not yet exist.
public enum DiskSpacePreflight {
    public static let standardMinimumBytes: Int64 = 1 * 1024 * 1024 * 1024
    public static let largeArtifactMinimumBytes: Int64 = 4 * 1024 * 1024 * 1024

    public enum Capacity: Equatable, Sendable {
        case available(Int64)
        case insufficient(available: Int64, required: Int64)
        case unknown(DiskSpacePreflightError)

        public var status: CheckStatus {
            switch self {
            case .available: return .passed
            case .insufficient: return .blocked
            case .unknown: return .unknown
            }
        }

        public var summary: String {
            switch self {
            case .available(let bytes):
                return "Destination volume has \(Self.gib(bytes)) GiB available, meeting the required threshold."
            case .insufficient(let bytes, let required):
                return "Destination volume has \(Self.gib(bytes)) GiB available, below the required \(Self.gib(required)) GiB."
            case .unknown(let failure):
                return failure.localizedDescription
            }
        }

        private static func gib(_ bytes: Int64) -> String {
            String(format: "%.1f", Double(bytes) / 1_073_741_824)
        }
    }

    public enum DiskSpacePreflightError: Error, LocalizedError, Equatable, Sendable {
        case unsafePath
        case capacityUnavailable
        case insufficient(available: Int64, required: Int64)

        public var errorDescription: String? {
            switch self {
            case .unsafePath:
                return "Destination path failed safety validation (symlink, permission, or invalid path)."
            case .capacityUnavailable:
                return "Unable to query available capacity on destination volume."
            case .insufficient(let available, let required):
                return "Available disk space (\(Self.gib(available)) GiB) is below required minimum (\(Self.gib(required)) GiB)."
            }
        }

        private static func gib(_ bytes: Int64) -> String {
            String(format: "%.1f", Double(bytes) / 1_073_741_824)
        }
    }

    /// Injectable disk-capacity inspector for deterministic, offline unit tests.
    public struct Inspector: PreflightCheck, Sendable {
        public let name: String
        public let destination: URL
        public let minimumBytes: Int64
        private let capacityReader: @Sendable (URL) -> Int64?

        public init(
            name: String = "disk-space-preflight",
            destination: URL = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true),
            minimumBytes: Int64 = DiskSpacePreflight.standardMinimumBytes,
            capacityReader: @escaping @Sendable (URL) -> Int64? = { Self.systemCapacity($0) }
        ) {
            self.name = name
            self.destination = destination
            self.minimumBytes = minimumBytes
            self.capacityReader = capacityReader
        }

        public func evaluate() -> CheckStatus {
            inspect(destination: destination, minimumBytes: minimumBytes).status
        }

        public func inspect(destination: URL, minimumBytes: Int64) -> Capacity {
            guard minimumBytes >= 0, let ancestor = Self.safeExistingAncestor(for: destination) else {
                return .unknown(.unsafePath)
            }
            guard let bytes = capacityReader(ancestor), bytes >= 0 else {
                return .unknown(.capacityUnavailable)
            }
            return bytes >= minimumBytes
                ? .available(bytes)
                : .insufficient(available: bytes, required: minimumBytes)
        }

        public func require(destination: URL, minimumBytes: Int64) throws {
            switch inspect(destination: destination, minimumBytes: minimumBytes) {
            case .available:
                return
            case .insufficient(let available, let required):
                throw DiskSpacePreflightError.insufficient(available: available, required: required)
            case .unknown(let failure):
                throw failure
            }
        }

        public static func safeExistingAncestor(for destination: URL) -> URL? {
            guard destination.isFileURL else { return nil }
            let path = destination.path
            guard path.hasPrefix("/"), !path.contains("\0") else { return nil }
            let components = path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
            guard !components.contains("."), !components.contains("..") else { return nil }
            var current = URL(fileURLWithPath: "/", isDirectory: true)
            for component in components {
                current.appendPathComponent(component)
                var info = stat()
                if lstat(current.path, &info) == 0 {
                    guard (info.st_mode & S_IFMT) == S_IFDIR,
                          access(current.path, R_OK | X_OK) == 0 else {
                        return nil
                    }
                } else if errno == ENOENT {
                    return current.deletingLastPathComponent()
                } else {
                    return nil
                }
            }
            return current
        }

        public static func systemCapacity(_ volume: URL) -> Int64? {
            guard let values = try? volume.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey]),
                  let bytes = values.volumeAvailableCapacityForImportantUsage else {
                return nil
            }
            return bytes
        }
    }

    public static let systemInspector = Inspector()

    public static func inspect(destination: URL, minimumBytes: Int64) -> Capacity {
        systemInspector.inspect(destination: destination, minimumBytes: minimumBytes)
    }

    public static func require(
        destination: URL,
        minimumBytes: Int64,
        using inspector: Inspector = systemInspector
    ) throws {
        try inspector.require(destination: destination, minimumBytes: minimumBytes)
    }

    /// Existing verified artifacts may bypass the threshold check when explicitly reused.
    public static func requireForNewArtifact(
        destination: URL,
        minimumBytes: Int64,
        reusingVerifiedExisting: Bool,
        using inspector: Inspector = systemInspector
    ) throws {
        guard !reusingVerifiedExisting else { return }
        try inspector.require(destination: destination, minimumBytes: minimumBytes)
    }
}
