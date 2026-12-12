# Zann

Self-hosted password and secrets manager for individuals, small teams, and automated infrastructure — built on a shared Rust core with thin native clients.

> **Experimental (Pre-GA):** Zann is a pet project built with LLM assistance. It **has not undergone an independent security audit** and is **not recommended for production**. Until `v0.Y`, APIs, CLI flags, and config formats may change without backward compatibility.

![Zann COSMIC client with sidebar categories and synthetic login and key/value items](docs/screenshots/cosmic.png)

*COSMIC desktop client on Linux showing the synthetic offline demo vault.*

## Why Zann?

Most setups split human credentials and infrastructure secrets across separate tools. Zann keeps both in one self-hosted server with explicit trust boundaries:

| Plane | Who it's for | Encryption & trust model |
|---|---|---|
| **Personal vaults** | Individuals | **Client-side E2EE** (Argon2id + ChaCha20-Poly1305). The server stores opaque ciphertext and never sees plaintext or personal keys. |
| **Shared vaults** | Small teams | **Server-side encryption** (`ZANN_SMK`) with vault roles and group access control. |
| **Machine secrets** | CI/CD & NixOS | Scoped **service account tokens**, prefix-based ACLs, server fingerprint pinning, and fail-closed runtime delivery. |

Server threat model and trust boundaries: [crates/zann-server/SECURITY.md](crates/zann-server/SECURITY.md).

## Clients & platform status

All clients share one Rust core (`zann-core`, `zann-crypto`, `zann-client`, `zann-ui-core`, `zann-flows`) for cryptography, sync, validation, and policy. Shells own only native UI and OS integration.

| Client | Stack | Status | Guide |
|---|---|---|---|
| **Linux** | COSMIC (`libcosmic` / Iced) | Active — desktop app, offline replicas, passkey account login & recovery, local browser daemon | [apps/cosmic/README.md](apps/cosmic/README.md) |
| **Apple** | SwiftUI + UniFFI (`ZannCoreKit`) | Active — macOS, iPhone & iPad apps with Keychain integration and offline replicas *(system autofill extension in progress)* | [apps/apple/README.md](apps/apple/README.md) |
| **Browser** | Chromium MV3 + Rust WASM | Active — opt-in login autofill, site icons, and passkey registration/assertions via authenticated local daemon | [docs/chromium-extension.md](docs/chromium-extension.md) |
| **CLI** | Rust (`zann`) | Active — server-oriented CLI for automation, CI/CD, and NixOS/systemd secret delivery | [docs/CLI.md](docs/CLI.md) |
| **Server** | Rust (Axum + PostgreSQL) | Active — sync API, shared vaults, OIDC + built-in + passkey auth, service accounts | [docs/INSTALL.md](docs/INSTALL.md) |

*Native clients and the CLI are currently built from source; prebuilt release binaries and Windows/Android shells are planned.*

## Key features

### For people
- **Encrypted offline replicas** — unlock, search, edit, export, snapshot, and verify offline; changes queue and sync when back online.
- **Passkeys** — store syncable website passkeys (with CXF / Bitwarden / KeePassXC exchange), plus passkey sign-in and resumable recovery for your Zann account.
- **Browser autofill** — Chromium extension paired with the desktop app over a Noise-encrypted local IPC channel (no vault keys or plaintext cached in the browser).
- **Multi-account & hardware unlock** — multiple account replicas per server, independent device unlock password, OS keystore, and FIDO2 `hmac-secret` hardware keys.
- **Portable encrypted backups** — streaming multi-recipient encrypted archives, plus fresh-confirmation guards on plaintext exports.
- **Everyday essentials** — TOTP codes, password & EFF-wordlist passphrase generator, item history, folders, favorites, tags, and trash.

### For teams & DevOps
- **Shared team vaults** — server-encrypted shared vaults with role-based access and change history.
- **Flexible auth** — OIDC, built-in password auth, and passkey account access.
- **CI/CD CLI** — service account tokens (via `--token-file` or `ZANN_SERVICE_TOKEN`, never CLI argv), prefix-scoped permissions, and server fingerprint pinning.
- **NixOS / systemd delivery** — generation-consistent credential materialization with fail-closed semantics ([docs/NixOS-Delivery.md](docs/NixOS-Delivery.md)).

## Quick start

Want to explore the Linux UI without starting a server? Use the [offline demo fixture](apps/cosmic/README.md#offline-ui-preview-no-server).

### 1. Start a local server

```bash
git clone https://github.com/constXife/zann
cd zann

# Generates a private 0600 .env with random peppers, builds, migrates, and starts on :8080
./scripts/dev-up.sh
# Or with just / Podman: `just dev-up` or `./scripts/dev-up.sh podman`
```

Requires Docker (or Podman) with Compose, Bash, and OpenSSL. For production self-hosting, backup volumes, and `config/config.example.yaml`, see the [Install Guide](docs/INSTALL.md).

### 2. Build and run a client

- **Linux (COSMIC)** — via Nix (`nix build .#zann-cosmic && ./result/bin/zann-cosmic`) or from source ([apps/cosmic/README.md](apps/cosmic/README.md)).
- **macOS / iOS / iPadOS (SwiftUI)** — `just macos-install` on Apple silicon, or XcodeGen build ([apps/apple/README.md](apps/apple/README.md)).
- **Chromium extension** — build WASM + native messaging host and pair with the desktop app ([docs/chromium-extension.md](docs/chromium-extension.md)).

### 3. Connect and sync

1. Connect the client to `http://localhost:8080` (or your server URL).
2. Sign in or register, then set up your device unlock password and personal vault.
3. Complete the initial sync — after that, day-to-day reading, searching, and editing work offline too.

*(Upgrading from an old standalone local-only vault? See [docs/migrations/server-first-clients.md](docs/migrations/server-first-clients.md).)*

## DevOps & CI/CD example

```bash
# 1) Create a prefix-scoped service account token on the server
zann-server token create ci-prod infra:/

# 2) Configure a CLI context in CI (pass the token via file or ZANN_SERVICE_TOKEN)
zann config set-context ci \
  --addr https://zann.example.com \
  --token-file /run/secrets/zann-service-account-token \
  --vault infra

# 3) Fetch a machine secret
zann secret get services/api/key --vault infra
```

See [Machine Secrets](docs/Machine-Secrets.md) and [NixOS Secret Delivery](docs/NixOS-Delivery.md) for the full operating model.

## Architecture

```mermaid
flowchart TB
    subgraph Native["Native Clients (Shared Rust Core)"]
        COSMIC["Linux (COSMIC)"]
        Apple["Apple (macOS / iOS / iPadOS)"]
    end

    Browser["Chromium Extension<br/>(MV3 + WASM)"]
    CLI["CLI (zann)<br/>CI/CD & NixOS"]
    Server["Zann Server<br/>(Axum + PostgreSQL)"]

    Browser -->|Noise-encrypted local IPC| Native
    Native -->|sync & auth| Server
    CLI -->|service tokens| Server

    classDef clientBox fill:#3b82f6,stroke:#1d4ed8,stroke-width:2px,color:#fff
    classDef serverBox fill:#8b5cf6,stroke:#6d28d9,stroke-width:2px,color:#fff

    class COSMIC,Apple,Browser,CLI clientBox
    class Server serverBox
```

Key workspace components:
- `crates/zann-server` — HTTP API (Axum, PostgreSQL, SQLx)
- `crates/zann-core`, `crates/zann-crypto`, `crates/zann-passkey`, `crates/zann-autofill` — domain models, cryptography, passkey ceremonies, and origin matching
- `crates/zann-client`, `crates/zann-client-sqlite`, `crates/zann-db`, `crates/zann-keystore` — sync engine, Config v2, encrypted SQLite replicas, and OS/FIDO2 keystores
- `crates/zann-ui-core`, `crates/zann-flows` — toolkit-neutral view models, generators, and headless state machines
- `crates/zann-ffi`, `crates/zann-daemon`, `crates/zann-native-host`, `crates/zann-browser` — UniFFI bindings and local browser IPC bridge
- `crates/zann-cli` — DB-free CLI for automation and secret delivery
- `apps/cosmic`, `apps/apple`, `apps/extension` — thin native shells and Chromium extension

Full architecture and capability ownership map: [docs/Architecture.md](docs/Architecture.md) and [docs/architecture/capabilities.md](docs/architecture/capabilities.md).

## Server sizing & baseline

- **Minimum (dev / low-load):** 1 vCPU, 128 MB RAM
- **Recommended (sustained load):** 2 vCPU, 512 MB RAM
- **Local k6 "morning sync" baseline** (~500 VUs, ~2.5k req/s): ~100 MiB RSS, 0 5xx errors ([loadtest/k6/scenarios/morning_sync.js](loadtest/k6/scenarios/morning_sync.js)).

## Stability & security notice

Zann is currently **Pre-GA (experimental)**.

- **Before `v0.Y`:** breaking changes to APIs, CLI commands, and config formats may happen without backward compatibility (marked with `!` or `BREAKING CHANGE:` in PRs).
- **Starting at `v0.Y`:** a formal stability policy will cover API compatibility, config migrations, and client/server version windows.
- **Security:** this codebase was developed with LLM assistance and has **not** passed an external security audit. Use at your own risk for testing, learning, and non-critical workloads.

## Tech stack

- **Core & Server:** Rust, Axum, PostgreSQL, SQLite, SQLx, Argon2id, ChaCha20-Poly1305, Noise NK / SPAKE2
- **Clients:** `libcosmic` (Linux), SwiftUI + UniFFI (Apple), MV3 + Rust WASM (Chromium)
- **Ops & Observability:** Docker/Podman Compose, Nix flakes, GitHub Actions, Prometheus, OpenTelemetry

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for local development setup, tests, and architecture checks.

## License

MIT License — see [LICENSE](LICENSE).

Copyright 2025 constXife
