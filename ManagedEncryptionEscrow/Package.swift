// swift-tools-version:6.0
import PackageDescription

// Managed Encryption Escrow shares one executable for the window, CLI and
// privileged service.
let package = Package(
    name: "ManagedEncryptionEscrow",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "managedencryptionescrow", targets: ["ManagedEncryptionEscrowApp"])
    ],
    dependencies: [.package(name: "Crypt", path: "..")],
    targets: [
        .target(
            name: "ManagedEncryptionEscrowXPC",
            path: "Sources/ManagedEncryptionEscrowXPC"
        ),
        .executableTarget(
            name: "ManagedEncryptionEscrowApp",
            dependencies: [
                "ManagedEncryptionEscrowXPC",
                "ManagedEncryptionEscrowHelper",
                .product(name: "CryptCheckin", package: "Crypt"),
            ],
            path: "Sources/ManagedEncryptionEscrowApp"
        ),
        .target(
            name: "ManagedEncryptionEscrowHelper",
            dependencies: [
                "ManagedEncryptionEscrowXPC",
                .product(name: "CryptCheckin", package: "Crypt"),
            ],
            path: "Sources/ManagedEncryptionEscrowHelper"
        ),
        .testTarget(
            name: "ManagedEncryptionEscrowAppTests",
            dependencies: [
                "ManagedEncryptionEscrowApp",
                "ManagedEncryptionEscrowHelper",
                "ManagedEncryptionEscrowXPC",
                .product(name: "CryptCheckin", package: "Crypt"),
            ],
            path: "Tests/ManagedEncryptionEscrowAppTests"
        )
    ]
)
