import Foundation
import XCTest
@testable import SwiftBoundedRetry

final class BoundedRetryTests: XCTestCase {
    func testServiceFailureClassifiesHTTPStatusesAndRetryAfter() {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let url = URL(string: "https://example.invalid/resource")!

        let unauth = HTTPURLResponse(url: url, statusCode: 401, httpVersion: nil, headerFields: nil)!
        let unauthFailure = ServiceFailure(http: unauth, now: now)
        XCTAssertEqual(unauthFailure.category, .authentication)
        XCTAssertFalse(unauthFailure.isTransient)

        let forbidden = HTTPURLResponse(url: url, statusCode: 403, httpVersion: nil, headerFields: nil)!
        let forbiddenFailure = ServiceFailure(http: forbidden, now: now)
        XCTAssertEqual(forbiddenFailure.category, .permission)
        XCTAssertFalse(forbiddenFailure.isTransient)

        let rateLimited = HTTPURLResponse(
            url: url,
            statusCode: 429,
            httpVersion: nil,
            headerFields: ["Retry-After": "12"]
        )!
        let rateLimitFailure = ServiceFailure(http: rateLimited, now: now)
        XCTAssertEqual(rateLimitFailure.category, .rateLimit)
        XCTAssertTrue(rateLimitFailure.isTransient)
        XCTAssertEqual(rateLimitFailure.retryAfter, 12)

        let targetDate = now.addingTimeInterval(25)
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
        let httpDate = formatter.string(from: targetDate)

        let unavailable = HTTPURLResponse(
            url: url,
            statusCode: 503,
            httpVersion: nil,
            headerFields: ["Retry-After": httpDate]
        )!
        let serviceFailure = ServiceFailure(http: unavailable, now: now)
        XCTAssertEqual(serviceFailure.category, .service)
        XCTAssertTrue(serviceFailure.isTransient)
        XCTAssertEqual(serviceFailure.retryAfter ?? -1, 25, accuracy: 1.0)
    }

    func testServiceFailureClassifiesNSURLErrorsWithoutLeakingRawError() {
        let timeout = NSError(
            domain: NSURLErrorDomain,
            code: NSURLErrorTimedOut,
            userInfo: [NSLocalizedDescriptionKey: "https://secret.example.invalid/token"]
        )
        let timeoutFailure = ServiceFailure.classify(timeout)
        XCTAssertEqual(timeoutFailure.category, .transport)
        XCTAssertTrue(timeoutFailure.isTransient)
        XCTAssertFalse(timeoutFailure.localizedDescription.contains("secret.example.invalid"))

        let tlsError = NSError(domain: NSURLErrorDomain, code: NSURLErrorServerCertificateUntrusted)
        let tlsFailure = ServiceFailure.classify(tlsError)
        XCTAssertEqual(tlsFailure.category, .tls)
        XCTAssertFalse(tlsFailure.isTransient)
    }

    func testBoundedRetrySucceedsAfterTransientFailuresWithRecordedDelays() async throws {
        var attempts = 0
        var recordedDelays: [TimeInterval] = []

        let value: String = try await BoundedRetry.run(
            policy: .default,
            sleep: { delay in recordedDelays.append(delay) }
        ) {
            attempts += 1
            if attempts <= 3 {
                throw ServiceFailure(category: .transport, isTransient: true)
            }
            return "ok"
        }

        XCTAssertEqual(value, "ok")
        XCTAssertEqual(attempts, 4)
        XCTAssertEqual(recordedDelays, [2, 5, 15])
    }

    func testBoundedRetryAbortsImmediatelyOnNonTransientFailure() async {
        var attempts = 0
        var sleeps = 0

        do {
            let _: Int = try await BoundedRetry.run(
                sleep: { _ in sleeps += 1 }
            ) {
                attempts += 1
                throw ServiceFailure(category: .authentication, isTransient: false)
            }
            XCTFail("Expected authentication failure to throw")
        } catch let failure as ServiceFailure {
            XCTAssertEqual(failure.category, .authentication)
        } catch {
            XCTFail("Unexpected error: \(error)")
        }

        XCTAssertEqual(attempts, 1)
        XCTAssertEqual(sleeps, 0)
    }

    func testBoundedRetryHonorsRetryAfterUpToCeilingAndAbortsAboveCeiling() async throws {
        var recordedDelays: [TimeInterval] = []
        var attempts = 0

        let result: Int = try await BoundedRetry.run(
            policy: BackoffPolicy(delays: [2, 5], maximumRetryAfter: 30),
            sleep: { delay in recordedDelays.append(delay) }
        ) {
            attempts += 1
            if attempts == 1 {
                throw ServiceFailure(category: .rateLimit, isTransient: true, retryAfter: 18)
            }
            return 42
        }
        XCTAssertEqual(result, 42)
        XCTAssertEqual(recordedDelays, [18])

        var excessiveSleeps = 0
        do {
            let _: Int = try await BoundedRetry.run(
                policy: BackoffPolicy(delays: [2, 5], maximumRetryAfter: 30),
                sleep: { _ in excessiveSleeps += 1 }
            ) {
                throw ServiceFailure(category: .rateLimit, isTransient: true, retryAfter: 31)
            }
            XCTFail("Expected excessive Retry-After to abort retries")
        } catch let failure as ServiceFailure {
            XCTAssertEqual(failure.category, .rateLimit)
        }
        XCTAssertEqual(excessiveSleeps, 0)
    }

    func testBoundedRetryPropagatesCancellationWithoutRetrying() async {
        var sleeps = 0
        do {
            let _: Int = try await BoundedRetry.run(
                sleep: { _ in sleeps += 1 }
            ) {
                throw NSError(domain: NSURLErrorDomain, code: NSURLErrorCancelled)
            }
            XCTFail("Expected CancellationError")
        } catch is CancellationError {
            XCTAssertEqual(sleeps, 0)
        } catch {
            XCTFail("Expected CancellationError, got \(error)")
        }
    }
}
