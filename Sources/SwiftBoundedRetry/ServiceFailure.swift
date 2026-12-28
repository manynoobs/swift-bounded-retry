import Foundation

/// Privacy-preserving failure classification.
///
/// Never retains request URLs, response bodies, headers, or raw underlying error text.
public struct ServiceFailure: Error, LocalizedError, Equatable, Sendable {
    public enum Category: String, Sendable, Equatable {
        case authentication
        case permission
        case rateLimit
        case service
        case transport
        case tls
        case invalidPayload
        case other
    }

    public let category: Category
    public let retryAfter: TimeInterval?
    public let isTransient: Bool

    public init(category: Category, isTransient: Bool = false, retryAfter: TimeInterval? = nil) {
        self.category = category
        self.isTransient = isTransient
        self.retryAfter = retryAfter
    }

    public init(http response: HTTPURLResponse, now: Date = Date()) {
        switch response.statusCode {
        case 401:
            self.init(category: .authentication)
        case 403:
            self.init(category: .permission)
        case 429:
            self.init(
                category: .rateLimit,
                isTransient: true,
                retryAfter: Self.parseRetryAfter(response.value(forHTTPHeaderField: "Retry-After"), now: now)
            )
        case 500...599:
            self.init(
                category: .service,
                isTransient: true,
                retryAfter: Self.parseRetryAfter(response.value(forHTTPHeaderField: "Retry-After"), now: now)
            )
        default:
            self.init(category: .other)
        }
    }

    public static func classify(_ error: Error) -> ServiceFailure {
        if let failure = error as? ServiceFailure {
            return failure
        }
        let nsError = error as NSError
        guard nsError.domain == NSURLErrorDomain else {
            return ServiceFailure(category: .other)
        }
        switch nsError.code {
        case NSURLErrorSecureConnectionFailed,
             NSURLErrorServerCertificateHasBadDate,
             NSURLErrorServerCertificateUntrusted,
             NSURLErrorServerCertificateHasUnknownRoot,
             NSURLErrorServerCertificateNotYetValid,
             NSURLErrorClientCertificateRejected,
             NSURLErrorClientCertificateRequired:
            return ServiceFailure(category: .tls)
        case NSURLErrorTimedOut,
             NSURLErrorCannotFindHost,
             NSURLErrorCannotConnectToHost,
             NSURLErrorNetworkConnectionLost,
             NSURLErrorDNSLookupFailed,
             NSURLErrorNotConnectedToInternet:
            return ServiceFailure(category: .transport, isTransient: true)
        default:
            return ServiceFailure(category: .transport)
        }
    }

    public var errorDescription: String? {
        switch category {
        case .authentication:
            return "Authentication required or credentials expired (HTTP 401)."
        case .permission:
            return "Request rejected due to insufficient permissions (HTTP 403)."
        case .rateLimit:
            return "Rate limit or quota exceeded (HTTP 429); retry after the cooldown window."
        case .service:
            return "Upstream service temporarily unavailable (HTTP 5xx)."
        case .transport:
            return "Network transport failed before receiving a valid response."
        case .tls:
            return "TLS handshake or certificate validation failed."
        case .invalidPayload:
            return "Response payload failed validation."
        case .other:
            return "Operation failed without a retryable classification."
        }
    }

    public static func parseRetryAfter(_ value: String?, now: Date = Date()) -> TimeInterval? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty,
           trimmed.allSatisfy({ $0.isASCII && $0.isNumber }),
           let seconds = Double(trimmed) {
            return seconds
        }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
        guard let date = formatter.date(from: trimmed) else { return nil }
        return max(0, date.timeIntervalSince(now))
    }
}
