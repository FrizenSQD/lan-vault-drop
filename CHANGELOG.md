# Changelog

All notable changes to **LAN Vault Drop** are documented in this file.

## [1.0.0] - 2026-12-06

### Added
- **Authenticated Encryption Engine (`VaultCipher`)**:
  - PBKDF2-HMAC-SHA256 key derivation (150,000 iterations) with random 16-byte CSPRNG salt and 12-byte nonce per encryption.
  - AES-256-GCM authenticated encryption (128-bit tag) with AAD binding over magic header, format version, and salt.
  - Compact binary `.lvdrop` envelope specification (`LVD1` + version + salt + nonce + tag + ciphertext) for both in-memory drops and offline file CLI (`encrypt`, `decrypt`, `inspect`).
- **Self-Contained ISO/IEC 18004 QR Code Encoder (`QrEncoder`)**:
  - Pure .NET implementation (Byte mode, Error Correction Level L, Versions 1–8, up to 192 UTF-8 bytes) with GF(256) Reed-Solomon ECC, finder/timing/alignment/version patterns, and 8-mask penalty optimization.
  - Crisp Unicode half-block terminal renderer (`█`, `▀`, `▄`, space) and scalable SVG path generator.
- **In-Memory Encrypted Drop Store (`DropStore`)**:
  - Stores payloads exclusively as encrypted `.lvdrop` envelopes (never plaintext in memory).
  - Enforces TTL expiration, configurable max downloads (default burn-after-read = 1), cryptographic memory scrubbing on burn/expiry, per-client brute-force PIN lockout, and post-decryption SHA-256 integrity checks.
- **Embedded Kestrel LAN HTTP Server & Mobile-First Web UI (`DropHttpServer`)**:
  - Zero-dependency local Wi-Fi web server requiring no Windows URLACL/admin elevation.
  - Responsive dark Web UI for phones to decrypt & download files, reveal & copy secret notes, or upload files/notes back to the PC (`receive` mode, with optional `--encrypt-saved` at-rest `.lvdrop` encryption).
  - Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`) and path-traversal protection on uploads.
- **Zero-Dependency .NET 11 Automated Test Suite**:
  - 31 unit, CLI, and live ephemeral-port HTTP integration tests covering roundtrips, bit-flip tamper detection, ISO 18004 QR invariants, TTL expiration, burn-after-read, brute-force lockout, and multipart upload workflows.
