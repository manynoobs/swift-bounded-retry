import Foundation
import XCTest
@testable import SwiftBoundedRetry

final class DiskSpacePreflightTests: XCTestCase {
    private var tempRoot: URL!

    override func setUpWithError() throws {
        let raw = FileManager.default.temporaryDirectory
            .appendingPathComponent("swift-bounded-retry-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: raw, withIntermediateDirectories: true)
        if let resolved = realpath(raw.path, nil) {
            defer { free(resolved) }
            tempRoot = URL(fileURLWithPath: String(cString: resolved), isDirectory: true)
        } else {
            tempRoot = raw.resolvingSymlinksInPath()
        }
    }

    override func tearDownWithError() throws {
        if let tempRoot {
            try? FileManager.default.removeItem(at: tempRoot)
        }
    }

    func testInspectorPassesAndBlocksDeterministically() throws {
        let target = tempRoot.appendingPathComponent("artifacts/release.tar.gz")
        let sufficient = DiskSpacePreflight.Inspector(
            destination: target,
            minimumBytes: 1_000_000_000,
            capacityReader: { _ in 2_000_000_000 }
        )
        XCTAssertEqual(sufficient.evaluate(), .passed)
        try sufficient.require(destination: target, minimumBytes: 1_000_000_000)

        let insufficient = DiskSpacePreflight.Inspector(
            destination: target,
            minimumBytes: 4_000_000_000,
            capacityReader: { _ in 500_000_000 }
        )
        XCTAssertEqual(insufficient.evaluate(), .blocked)
        XCTAssertThrowsError(try insufficient.require(destination: target, minimumBytes: 4_000_000_000)) { error in
            XCTAssertEqual(
                error as? DiskSpacePreflight.DiskSpacePreflightError,
                .insufficient(available: 500_000_000, required: 4_000_000_000)
            )
        }

        // Reusing a verified existing artifact explicitly bypasses the new-install space gate.
        try DiskSpacePreflight.requireForNewArtifact(
            destination: target,
            minimumBytes: 4_000_000_000,
            reusingVerifiedExisting: true,
            using: insufficient
        )
    }

    func testRejectsSymlinkedAncestorDirectory() throws {
        let realDir = tempRoot.appendingPathComponent("real", isDirectory: true)
        let linkDir = tempRoot.appendingPathComponent("link", isDirectory: true)
        try FileManager.default.createDirectory(at: realDir, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: linkDir, withDestinationURL: realDir)

        let targetThroughSymlink = linkDir.appendingPathComponent("nested/archive.bin")
        let inspector = DiskSpacePreflight.Inspector(capacityReader: { _ in 10_000_000_000 })

        let result = inspector.inspect(destination: targetThroughSymlink, minimumBytes: 1024)
        XCTAssertEqual(result, .unknown(.unsafePath))
        XCTAssertEqual(result.status, .unknown)
    }

    func testRejectsNonFileURLAndUnavailableCapacity() {
        let remote = URL(string: "https://example.invalid/archive.bin")!
        let inspector = DiskSpacePreflight.Inspector(capacityReader: { _ in 10_000_000_000 })
        XCTAssertEqual(inspector.inspect(destination: remote, minimumBytes: 1024), .unknown(.unsafePath))

        let unavailableInspector = DiskSpacePreflight.Inspector(capacityReader: { _ in nil })
        let local = tempRoot.appendingPathComponent("archive.bin")
        XCTAssertEqual(unavailableInspector.inspect(destination: local, minimumBytes: 1024), .unknown(.capacityUnavailable))
    }
}
