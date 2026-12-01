// swift-tools-version:6.0

import PackageDescription

let package = Package(
  name: "Crypt",
  platforms: [.macOS(.v13)],
  products: [
    .executable(name: "checkin", targets: ["checkin"]),
    .library(name: "CryptCore", targets: ["CryptCore"]),
    .library(name: "CryptCheckin", targets: ["CryptCheckin"]),
  ],
  dependencies: [
    .package(url: "https://github.com/apple/swift-argument-parser.git", from: "1.5.0"),
  ],
  targets: [
    .target(
      name: "CryptCore",
      swiftSettings: [.swiftLanguageMode(.v6)]
    ),
    .target(
      name: "CryptCheckin",
      dependencies: [
        "CryptCore",
        .product(name: "ArgumentParser", package: "swift-argument-parser"),
      ],
      path: "Sources/checkin",
      swiftSettings: [.swiftLanguageMode(.v6)]
    ),
    .executableTarget(
      name: "checkin",
      dependencies: ["CryptCheckin"],
      path: "Sources/checkin-entry"
    ),
    .testTarget(
      name: "CryptCoreTests",
      dependencies: ["CryptCore"],
      swiftSettings: [.swiftLanguageMode(.v6)]
    ),
  ]
)
