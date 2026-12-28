// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "swift-bounded-retry",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .library(
            name: "SwiftBoundedRetry",
            targets: ["SwiftBoundedRetry"]
        )
    ],
    targets: [
        .target(
            name: "SwiftBoundedRetry"
        ),
        .testTarget(
            name: "SwiftBoundedRetryTests",
            dependencies: ["SwiftBoundedRetry"]
        )
    ]
)
