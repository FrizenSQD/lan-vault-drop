# LAN Vault Drop

[![.NET 11](https://img.shields.io/badge/.NET-11.0-512BD4?logo=dotnet&logoColor=white)](https://dotnet.microsoft.com/)
[![Zero NuGet Dependencies](https://img.shields.io/badge/NuGet%20dependencies-0-10b981)](#architecture-overview)
[![Cipher](https://img.shields.io/badge/crypto-AES--256--GCM%20%2B%20PBKDF2-0ea5e9)](#lvdrop-envelope-format)
[![CI](https://github.com/FrizenSQD/lan-vault-drop/actions/workflows/ci.yml/badge.svg)](https://github.com/FrizenSQD/lan-vault-drop/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**LAN Vault Drop** is a zero-dependency local Wi-Fi AirDrop alternative built on **.NET 11**. Share files, photos, and clipboard notes directly between your PC and any phone on a trusted local Wi-Fi network — **storage** is sealed with **AES-256-GCM** (unlocked by a **6-digit PIN** with **burn-after-read** semantics), while **transport** uses **local HTTP without TLS (trusted LAN only)** via an **embedded QR code**.

---

## Why LAN Vault Drop in 2026?

Moving a quick file, photo, link, or clipboard note between a Windows/Linux workstation and an Android/iOS phone still pushes most people into ugly compromises: emailing attachments to themselves or uploading to third-party cloud drop sites. Meanwhile, AirDrop stays locked inside Apple's walled garden. *(Note: payloads are encrypted at rest with AES-256-GCM, but the built-in Kestrel server uses plain local HTTP without TLS — use only on trusted LANs and avoid sending sensitive credentials over untrusted networks.)*

**LAN Vault Drop** solves this cleanly:
- **Zero cloud, zero accounts, zero mobile apps to install** — any phone browser on your Wi-Fi works immediately.
- **No plaintext sitting in RAM** — payloads are encrypted into `.lvdrop` envelopes immediately on creation and scrubbed from memory the moment the download quota or TTL is reached.
- **Zero external NuGet dependencies** — built strictly on the .NET 11 Base Class Library and ASP.NET Core shared framework (Kestrel), guaranteeing fast, auditable, 100% offline builds.

---

## Features

- **Authenticated Encryption (`AES-256-GCM` + `PBKDF2-SHA256`)**
  - Derives 256-bit keys via `Rfc2898DeriveBytes.Pbkdf2` with **150,000 iterations** and a fresh CSPRNG **16-byte salt** + **12-byte nonce** per encryption.
  - Binds the `LVD1` magic header, version byte, and salt via GCM Associated Authenticated Data (AAD) and verifies a 128-bit authentication tag.
- **Built-in ISO/IEC 18004 QR Code Generator**
  - Pure C# QR encoder (Byte mode, ECC Level L, Versions 1–8) with GF(256) Reed-Solomon error correction and 8-mask penalty scoring.
  - Renders crisp Unicode half-block QR codes (`█`, `▀`, `▄`) directly in the terminal **and** scalable inline SVGs in the web UI.
- **Burn-After-Read & TTL Vault**
  - Defaults to `max-downloads = 1` and `ttl = 15` minutes. Once consumed or expired, ciphertext buffers are zeroed via `CryptographicOperations.ZeroMemory`.
- **PIN Brute-Force Protection & SHA-256 Integrity**
  - Per-client IP lockout (HTTP `429 Too Many Requests` + `Retry-After`) after repeated wrong PINs, constant-time secret verification, and post-decryption SHA-256 verification.
- **Two-Way Local Wi-Fi Transfer**
  - **PC → Phone**: `send` (files) and `note` (clipboard secrets) with one-tap copy and download.
  - **Phone → PC**: `receive` mode with drag-and-drop file upload, progress bar, path-traversal neutralization, and optional `--encrypt-saved` at-rest `.lvdrop` encryption.
- **Offline Encrypted File CLI**
  - Encrypt, decrypt, and inspect `.lvdrop` files completely offline without starting a web server.

---

## `.lvdrop` Envelope Format

Every encrypted payload (in memory and on disk) uses a deterministic 49-byte header followed by ciphertext:

```text
+-----------+---------+-----------+------------+----------+------------------+
| Magic (4) | Ver (1) | Salt (16) | Nonce (12) | Tag (16) | Ciphertext (N)   |
|  "LVD1"   |  0x01   |  CSPRNG   |   CSPRNG   | GCM 128b | AES-256-GCM data |
+-----------+---------+-----------+------------+----------+------------------+
|<-------- AAD (21 bytes) ------->|
```

- **Key Derivation**: `PBKDF2-HMAC-SHA256(pin, salt, 150_000, 32 bytes)`
- **Integrity**: Any 1-bit modification to `Salt`, `Nonce`, `Tag`, or `Ciphertext` fails GCM authentication with `AuthenticationTagMismatchException`.

---

## Installation

### Requirements
- [.NET 11 SDK](https://dotnet.microsoft.com/download) (for building from source) or the .NET 11 Runtime (`Microsoft.NETCore.App` + `Microsoft.AspNetCore.App`) for running pre-built release archives.

### Build from Source

```bash
git clone https://github.com/FrizenSQD/lan-vault-drop.git
cd lan-vault-drop
dotnet build -c Release LanVaultDrop.sln
```

Or publish a standalone release folder:

```bash
dotnet publish -c Release src/LanVaultDrop/LanVaultDrop.csproj -o ./publish
```

---

## Usage Examples

### 1. Send a file from PC to phone (burn-after-read)

```bash
lan-vault-drop send ./secret-archive.zip
```

With custom PIN, port, TTL (minutes), and download quota:

```bash
lan-vault-drop send ./photo.png --pin 482910 --port 8765 --max-downloads 2 --ttl 10
```

Scan the terminal QR code with your phone camera on the same Wi-Fi network, enter the 6-digit PIN, and the file decrypts and downloads immediately.

### 2. Send an encrypted clipboard note

```bash
lan-vault-drop note "Wi-Fi: Studio5G / Pass: C0ff33!2026" --ttl 5
```

### 3. Receive files & notes from phone to PC

```bash
lan-vault-drop receive --out ./inbox --pin 739104
```

Save incoming uploads directly as encrypted `.lvdrop` envelopes on disk:

```bash
lan-vault-drop receive --out ./vault-inbox --encrypt-saved
```

### 4. Offline `.lvdrop` file encryption, inspection & decryption

```bash
# Encrypt any file into an authenticated .lvdrop envelope
lan-vault-drop encrypt ./backup.db ./backup.db.lvdrop --pin 482910

# Inspect header metadata (magic, salt, nonce, auth tag, payload size) without decrypting
lan-vault-drop inspect ./backup.db.lvdrop

# Decrypt and verify GCM tag + SHA-256
lan-vault-drop decrypt ./backup.db.lvdrop ./backup.restored.db --pin 482910
```

### 5. Render a QR code in terminal (and optional SVG)

```bash
lan-vault-drop qr "http://192.168.1.42:8765" --svg ./vault-qr.svg
```

---

## Architecture Overview

```text
src/LanVaultDrop/
├── Crypto/
│   ├── VaultCipher.cs         # PBKDF2-SHA256 + AES-256-GCM .lvdrop envelope engine
│   └── PinGenerator.cs        # CSPRNG PIN/ID generator & constant-time secret comparison
├── Qr/
│   └── QrEncoder.cs           # Pure .NET ISO/IEC 18004 QR encoder (GF(256) RS, half-block & SVG)
├── Core/
│   ├── DropModels.cs          # Domain records, statuses, metadata, upload results
│   └── DropStore.cs           # Thread-safe encrypted drop store, TTL, burn-after-read, rate limiter
├── Network/
│   └── LanAddressResolver.cs  # Preferred local Wi-Fi / Ethernet IPv4 detection
├── Server/
│   ├── DropHttpServer.cs      # Embedded Kestrel HTTP server + REST API + security headers
│   └── WebUiTemplates.cs      # Offline mobile-first dark Web UI (HTML/CSS/JS + inline SVG QR)
├── Cli/
│   └── CliRunner.cs           # CLI argument parser and command dispatcher
└── Program.cs                 # Entry point & graceful Ctrl+C shutdown

tests/LanVaultDrop.Tests/      # Self-contained zero-NuGet .NET 11 test runner (31 tests)
```

---

## Running Tests

No NuGet restore or external test adapter is required — run the full test suite (unit, QR ISO invariants, CLI, and live ephemeral-port HTTP integration tests) directly:

```bash
dotnet run -c Release --project tests/LanVaultDrop.Tests/LanVaultDrop.Tests.csproj
```

---

## Security Notes

- **LAN Threat Model**: LAN Vault Drop is designed for trusted or semi-trusted local Wi-Fi networks where you want zero cloud exposure, PIN gating, per-IP brute-force protection, and ephemeral burn-after-read storage. The transport between browser and local Kestrel uses plain HTTP so mobile phones do not hit self-signed certificate blocks; for hostile public Wi-Fi networks, use the offline `encrypt` / `decrypt` `.lvdrop` workflow or tunnel over WireGuard/Tailscale.
- **No Secret Persistence**: In `send` and `note` modes, plaintext is never written to disk and encrypted envelopes are wiped from memory with `CryptographicOperations.ZeroMemory` upon burn or expiration.

---

## License

MIT License — Copyright (c) 2026 Timur Tugarin. See [LICENSE](LICENSE) for details.
