import Foundation

/// Defines bounded retry delays and a hard ceiling for server-requested `Retry-After` delays.
public struct BackoffPolicy: Equatable, Sendable {
    /// Delay before each retry attempt; `delays.count` defines the maximum retry count.
    public let delays: [TimeInterval]

    /// Upper bound on server-supplied `Retry-After` values. Any requested delay above
    /// this ceiling aborts retries immediately rather than polling prematurely.
    public let maximumRetryAfter: TimeInterval

    /// Default policy: three retries (four total attempts) at 2s, 5s, and 15s,
    /// capping `Retry-After` honors at 60 seconds.
    public static let `default` = BackoffPolicy(delays: [2, 5, 15], maximumRetryAfter: 60)

    public init(delays: [TimeInterval] = [2, 5, 15], maximumRetryAfter: TimeInterval = 60) {
        self.delays = delays.filter { $0.isFinite && $0 >= 0 }
        self.maximumRetryAfter = maximumRetryAfter.isFinite && maximumRetryAfter >= 0 ? maximumRetryAfter : 60
    }
}
