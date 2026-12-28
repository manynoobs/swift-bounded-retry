import Foundation

/// Bounded, cancellation-safe retry executor for explicitly idempotent fetches and probes.
///
/// Never wrap non-idempotent mutations (installations, interactive prompts, or payments).
public enum BoundedRetry {
    public static let maximumRetryAfter: TimeInterval = BackoffPolicy.default.maximumRetryAfter

    public static func run<T>(
        policy: BackoffPolicy = .default,
        classifier: @Sendable (Error) -> ServiceFailure = { ServiceFailure.classify($0) },
        sleep: (TimeInterval) async throws -> Void = { seconds in
            try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
        },
        operation: () async throws -> T
    ) async throws -> T {
        var retries = 0
        while true {
            try Task.checkCancellation()
            do {
                let result = try await operation()
                try Task.checkCancellation()
                return result
            } catch {
                let nsError = error as NSError
                if Task.isCancelled ||
                    error is CancellationError ||
                    (nsError.domain == NSURLErrorDomain && nsError.code == NSURLErrorCancelled) {
                    throw CancellationError()
                }
                let failure = classifier(error)
                guard retries < policy.delays.count, failure.isTransient else {
                    throw error
                }
                if let after = failure.retryAfter,
                   !after.isFinite || after > policy.maximumRetryAfter || after < 0 {
                    throw error
                }
                let delay = max(policy.delays[retries], failure.retryAfter ?? 0)
                retries += 1
                try await sleep(delay)
            }
        }
    }
}
