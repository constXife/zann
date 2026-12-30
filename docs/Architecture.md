---
title: Zann client architecture
description: Normative architecture shared by the CLI, COSMIC, and Apple clients.
---

This document describes the target architecture shared by the CLI, COSMIC and
Apple clients. It is normative for new code. Existing deviations are migration
exceptions recorded in [`architecture/capabilities.md`](architecture/capabilities.md).

The decision to converge the clients is recorded in
[`ADR 0001`](adr/0001-shared-client-core.md). The capability map is the source
of truth for ownership and allowed extension points. The machine-facing secret
plane, rotation ownership and the scope of runtime delivery are specified by
[`ADR 0004`](adr/0004-machine-secret-plane.md).
Device unlock and independent account key custody are specified by
[`ADR 0010`](adr/0010-device-unlock-account-keys.md). Shared-only random cache-key
enrollment and purpose-bound account envelopes are specified by
[`ADR 0012`](adr/0012-shared-only-account-cache-keys.md).
The versioned runtime delivery profile and generation publication contract are
specified by [`ADR 0005`](adr/0005-runtime-secret-delivery-profiles.md).

`zann-passkey` is a headless core capability over `zann-core`,
`zann-autofill` and feature-gated ES256 in `zann-crypto`. It owns pure passkey
ceremonies and immutable assertions; persistence keeps the existing Item model.
Personal-only eligibility belongs to `zann-core::item_policy`, and native
read/list projection stays in `zann-ui-core`. The opt-in Chromium provider (#293)
uses request-bound daemon tickets and an extension-only confirmation window, with origins admitted in Rust. OS providers
remain #294; see ADR 0006 and the capability map.

## Goals

- One implementation of every security- or consistency-sensitive capability.
- Thin clients that translate typed state into platform UI and execute effects.
- No client-specific interpretation of crypto, protocol, auth or sync policy.
- Explicit, versioned contracts for persisted state and server traffic.
- New clients are adapters over shared services, flows and presentation models.
- Dependency direction and client conformance are enforced in CI.

## Non-goals

- Sharing widgets or layout between libcosmic and SwiftUI.
- Forcing the server-only CLI through SQLite or an FFI boundary.
- Hiding platform integrations such as tray, biometrics or file pickers in the
  domain layer.
- Preserving internal APIs while the current client forks are consolidated.

## Layers and dependency direction

Dependencies point down. Lower layers never import a client framework or call
back into a shell.

```text
CLI / COSMIC
  |---> zann-client
  |       |---> zann-core
  |       |---> zann-protocol (planned)
  |       `---> zann-keystore (os-credentials feature only)
  |---> zann-client-sqlite ---> zann-db
  |---> zann-flows (Connect and unlock policy active) ---> zann-ui-core / pure domain types
  `---> zann-ui-core -----------> zann-core

non-Rust consumer ---> zann-ffi ---> zann-client / zann-flows / zann-ui-core
```

zann-ffi is an edge adapter over the application and presentation APIs. It is
not an application layer and Rust clients must not use FFI types as their
internal domain model.

Apple shells consume `zann-ffi` through the `apps/apple/ZannCoreKit` Swift
package. `build-xcframework.sh` compiles `libzann_ffi.a` for macOS, iOS and the
iOS simulator (arm64), packs them into `ZannFFI.xcframework` and generates the
Swift bindings from the built library; neither is committed. Deployment targets
come from the package's `platforms` (Rust's iOS default of 10.0 cannot link the
blake3 NEON objects). The macOS app in `apps/apple` (XcodeGen spec `project.yml`; the
`.xcodeproj` is generated) links ZannCoreKit and supplies Keychain
implementations of `PlatformKeystore` and `PlatformSecretStore` to
`create_core`. The `apple` CI job builds the package, runs its binding tests on
macOS, links them for both iOS slices, then tests the macOS app and the mobile
app's unit/UI suites on an iPhone and an iPad simulator. The `ZannMobile`
target (#273/#274) reuses common connect/unlock models, uses scoped Keychain and
LocalAuthentication ports and a native system web session. Its adaptive vault
workspace (#275) keeps context/list/detail routes and scroll bookmarks outside
the layout branches; shared Apple models retain selection and Rust-owned
editor drafts. Device preference controls, item fields and reveal state are
shared with macOS. Native columns and touch/keyboard adaptation stay in SwiftUI.
The XCFramework build generates deployment settings from `Package.swift` for
the mobile app. Mobile tests use an explicit XCTest-only iOS 17 floor; the app
remains on iOS 16. A profile guard prevents a mobile Release build from using
debug bindings, and CI builds release slices without the test fixture.

The shared client's iOS HTTP dependency selects `native-tls` at compile time,
so discovery, authentication, OIDC, sync and secret reads use Apple's
Security.framework trust evaluation, including explicitly trusted device CA
profiles. Other targets retain Rustls with native roots. iOS does not use the
Unix certificate-file probe in `rustls-native-certs`; no CA bundle is embedded
and certificate/hostname verification stays enabled. Apple's native backend
currently supports TLS 1.2; the shared `zann-client::http` builder enforces a
TLS 1.2 minimum for every production HTTP transport. TLS 1.3 on iOS would
require a platform-verifier integration.

Apple platform composition lives outside `AppModel`: the common
`apps/apple/Zann/Composition` opener receives explicit storage and platform
ports, and `Platform/macOS/MacComposition.swift` alone starts desktop browser
IPC. macOS retains its existing Application Support/bundle-identifier root and
Keychain namespaces. The mobile composition contract (#272) uses only the
configured App Group container's `Library/Application Support/Zann` root for
the database, Config v2, locks and snapshots; preferences sit beside the database.
An unavailable container is an error, never a second private root. The DWK
service and vault Keychain group are explicit identities shared with a future
provider; app auth tokens require a distinct app-only group, excluded from the
provider's entitlements. `project.yml` supplies mobile identity settings to
generated Info.plist and entitlements. The provider's independent unlock and
cross-process concurrency contract remains #277; sharing a root alone does not
establish it.

`zann-client::oidc` owns explicit `Loopback` and `Application` callback
transports. The Apple system web-session adapter forwards the OS callback URI;
exact redirect/state checks, PKCE, bounded provider requests and session commit
remain in the Rust owner. `zann-ffi::session::oidc` projects one consumable login
and never exports provider tokens or verifiers. Mobile background invalidation
and the native privacy cover prevent late unlock results from restoring a
visible session; clipboard expiration uses the native OS alongside owned-write
checks. See `apps/apple/README.md` for IdP registration and device verification.

`zann-flows::connect` is active: COSMIC consumes its reducer directly and Apple
uses its pure UniFFI projection. The reducer owns method/registration selection,
trust sequencing, Back/Cancel, operation admission and stale-result rejection.
Shells execute typed effects through canonical application APIs and keep opaque
prepared/trust/browser handles local. They validate instance, operation and phase
before installing results. No runtime, transport or platform IO enters the flow.
`zann-flows::unlock` owns the four password phases, post-connect/restart routing,
operation admission and stale-result rejection, startup remembered-unlock admission,
focus-loss policy and idle deadlines. Shells own widgets, clocks and native IO;
the local service owns hardware presence and key custody. Idle locking covers the
whole unlocked session, including account selection and recovery. Remaining startup
orchestration and vault flows stay tracked by MIG-006 / #258.
`zann-protocol` remains planned; its interim canonical owner is in the capability map.

Local vault commands and read models are defined by
`zann-client::app::local::LocalVaultService`. The `zann-client-sqlite/local-vault`
feature implements the port with explicit native paths, SQLite, remembered
unlock and maintenance operations. Device-unlock and credential ports are injected into
`LocalVault::open` as `LocalVaultPorts`; the URI and file-location desktop
factories select platform backends, and native shells supply their own
through `zann-ffi::create_core`.
Hardware enrollment reports credential creation before its second-touch
verification and publishes nothing if verification fails. COSMIC calls the port directly; `zann-ffi`
only converts records and forwards calls for non-Rust consumers. Backup,
snapshot and verification implementations live in the same native adapter;
the transitional `zann-app` package has been removed.

## Boundary rules

### Shells

The CLI, COSMIC and Apple shells may own:

- argument parsing, terminal formatting and process exit behaviour;
- widgets, layout, navigation and framework lifecycle;
- libcosmic tasks/subscriptions and SwiftUI lifecycle adapters;
- platform clipboard, tray, biometrics, browser and file-dialog adapters;
- mapping a small, closed set of abstract icons to toolkit icons.

They must not own:

- HTTP routes, wire DTOs, auth headers, fingerprint or token policy;
- KDF, encryption, payload integrity or key derivation;
- sync cursors, conflict, version or deletion semantics;
- persisted shared-config schemas or credential serialization;
- category, filtering, masking or field-ordering policy.

An adapter may translate a typed shared error into presentation text. It must
not recover semantics from free-form error strings.

### Application and flows

`zann-client` owns remote access and application-session orchestration. The
crate defaults to `remote`; persisted configuration is an explicit `config`
feature and exposes only the crash-safe v2 repository. The opt-in
`session` surface composes `remote` with `auth-lock` and owns DB-free password
login plus authenticated refresh/logout orchestration without pulling SQLite, `zann-db`,
`zann-keystore` or a platform keyring. Plaintext v1 config writers and raw
bearer helpers are not part of the canonical package. The concrete
OS-store adapter is a separate `os-credentials` feature; selecting `remote`,
`config` or `session` alone never pulls a keyring implementation. That adapter
selects only the thin `zann-keystore/secret-store` surface with default
features disabled, so token storage never brings remembered-unlock, FIDO or
raw-HID dependencies with it.

The clean crate exposes one low-level discovery primitive:
`zann_client::probe::probe_system_info`. It owns its redirect-free client,
bounds the response body and returns system information only after the signed
server identity verifies.

COSMIC and FFI use the shared `AppClient`. The retired Tauri auth/config
fork has been deleted (#249). The shared boundary durably records in-flight
password-login, refresh and logout operations. Password login is intentionally
limited to an already-pinned connection and a present-or-absent profile; it
cannot create, pin, relocate, open SQLite or activate a shell. AppClient owns
the native activation, OIDC and sync composition above that low-level boundary;
future service-token session activation must use the same canonical owners.

Headless flows accept typed events and return state plus declarative effects:

```text
handle(State, Event) -> (State, Vec<Effect>)
```

Flows have no UI toolkit, async runtime or global filesystem dependency.
Long-running effects carry an operation ID and cancellation handle. A late
response from an older operation cannot mutate current state.

### Domain, protocol and presentation

`zann-autofill` owns canonical website origins, PSL registrable domains,
per-website login rules, match precedence and fill admission (#198). It is headless and depends
only on `zann-core` internally. `zann-ui-core` consumes its typed editor policy;
future browser/native adapters must use the same matching owner. Its vendored
ICANN + PRIVATE PSL and equivalent-domain data are build-time digest-pinned,
with no runtime fetch. See [the autofill contract](autofill.md).

The native local browser service is `zann-daemon` (#199), a single-owner
application service over an injected `LocalVaultService`. COSMIC and desktop
FFI production composition explicitly host it over their existing vault instance;
`create_core` remains a storage factory and `start_browser_service` is a separate
idempotent native lifecycle operation; a standalone
binary explicitly composes its own instance. The private socket has one owner
per client root; a second host is refused. Native Settings holds an
in-process management capability for one-time-code issuance and browser revocation,
never a browser-accessible admin endpoint. Code pairing is channel-bound SPAKE2;
the shared bootstrap client publishes a durable server pin only after mutual
confirmation and native enrollment.
`zann-crypto` owns Ed25519 and optional Noise primitives; matching remains in
`zann-autofill`, and TOTP interpretation/generation remains in `zann-ui-core`.
The daemon composes those owners and exports only bounded browser use cases.
The stateless `zann-native-host` selects only the DB/crypto-free framing
feature of `zann-client`. Desktop-only FFI dependency selection leaves iOS and
Android builds free of the native daemon. See [the IPC contract](browser-ipc.md).

The Chromium extension (`apps/extension`, #25) is an MV3 toolbar popup and an
opt-in HTTPS field chooser over the
`zann-browser` WASM edge. `zann-client::browser_ipc` owns the shared wire records,
transcripts, serialized single-flight client state and bounded local autofill
usage/ranking policy; the daemon no longer
maintains a parallel protocol module. `browser-ipc` compiles without remote,
config, Tokio, SQLite or keystore features. WASM projects that owner, `zann-crypto`, and toolkit-neutral `zann-ui-core`
login filtering/window projections. JS extracts document identity from Chrome APIs and implements
bounded isolated-world DOM reads/writes; Rust retains URL/pairing/release rules.
Chrome owns the exact-host and optional all-HTTPS grants. The all-HTTPS grant enables top-document field suggestions. Passkey handling requires an exact-host grant.
The inline chooser is an extension-origin iframe; its worker binds both ports to
browser-observed top document identity and the iframe's read-only ancestor
origins, and injects released secrets directly
into the selected document, never into the chooser. Both browser surfaces rank
complete searches by native match quality and local successful-fill recency.
A short-lived account hint for the same tab, origin and vault selection
uses that same ranker during split sign-in. Username steps revalidate the
native result revision and leave persistent usage untouched.
Both surfaces share a virtual DOM list over the `zann-ui-core::login_list`
view. Public title/username filtering preserves the established ordering and
never changes native admission. The Chrome storage adapter retains only bounded opaque MRU identifiers, never
URLs, account names or secrets; usage does not mutate vault/sync records. Toolbar capture remains a
separate explicit review surface. Capture uses the same native selection lease and canonical atomic item creation
as native editing. See [the extension build and threat contract](chromium-extension.md).


`zann-core` contains domain models, invariants, policies and ports. It does not
know about reqwest, Tauri, libcosmic, Clap, database rows or OS paths.

`zann-yaml` owns the YAML decoding rules and redacted diagnostics shared by
the server and runtime delivery. Its only direct dependencies
are Serde and the deserializer in `serde-saphyr`. This keeps the standalone
`zann-client/delivery` feature independent of domain and crypto crates.

`zann-protocol` contains versioned, serde-compatible wire contracts shared by
server and client transport. It contains no HTTP client, persistence, runtime or
business orchestration.

`zann-ui-core` produces toolkit-neutral view data: categories, folder trees,
filters, ordered fields, labels, masking/copy/reveal policy and TOTP parameters.
It does not produce Vue components, libcosmic widgets or translated prose
errors.

### Infrastructure and security

`zann-crypto` is the only implementation of KDF, payload encryption,
authentication and integrity primitives. Other crates call its typed API; they
do not wrap copied algorithms.

`zann-db` implements persistence ports and owns database-specific details.
`zann-keystore` implements credential storage. Neither decides UI, auth-flow or
sync policy. Its generic secret store uses a versioned physical namespace that
cannot address the historical DWK or CLI entries. Those are reachable only
through explicit compatibility adapters; the CLI adapter is read-only.

## Single-writer invariants

State that crosses client or process boundaries has one writer abstraction:

- `ConfigRepository`: schema versioning, migrations, locking and atomic replace;
- `CredentialStore`: access/refresh/service tokens and stored secret material;
- `RemoteClient`: routes, headers, TLS/fingerprint handling and error decoding;
- `SyncEngine`: cursor, version, conflict and deletion semantics;
- `AppClient`: authenticated existing-target composition and operation-scoped
  sync-store selection;
- `zann-crypto`: KDF and encrypted-payload format.

Clients may keep private UI preferences in client-specific files. Shared
connection metadata is namespaced and versioned. Credentials are not persisted
in shared JSON configuration.

Paths are injected through a typed `ClientPaths` value. No service derives a
second implicit `$HOME/.zann` root after an application has selected its root.
Credential references are bound to that canonical root; moving a migrated
repository is an explicit migration operation, not an implicit path change.

Config v2 is published beside, not over, the legacy file:

```text
client-config.json          versioned, secret-free canonical state
client-config.lock          permanent cross-process lock target
client-config.credential.lock
                            permanent credential-lifecycle operation lock
client-auth.lock            permanent root-scoped authentication operation lock
client-config.backup.json   previous valid v2 generation
client-config.restore.json  durable, idempotent restore journal (normally absent)
client-config.credential-intent.json
                            secret-free credential transaction/cleanup intent
client-auth.intent.json     secret-free exactly-once auth-operation intent
config.json                 legacy migration source, read-only to v2 clients
```

The repository exposes locked mutations against the latest revision, not a
whole-document `save(snapshot)` operation. Migration writes and verifies
deterministic, repository- and source-bound credential references before
publishing v2. It
retains a digest of the legacy config and known-host files and reports
divergence if an older client changes them; it never silently merges or
overwrites that change. Each client claims its own legacy projection
atomically, so startup order cannot choose which shell receives the active
connection.

An existing backup blocks fresh initialization when the primary is missing.
Recovery is explicit, never falls back from a future schema, and advances the
revision beyond both the predecessor backup and the potentially lost primary
generation. A restore that swaps two valid generations is completed from a
durable journal before any later repository operation.

All three process locks use the same owner implementation. Their files remain
empty and permanent; ownership lives only in the operating-system lock held by
an open handle. Before and after acquisition the implementation verifies that
the path still identifies that handle, rejects indirect/non-regular targets
(including Windows reparse points and Unix hard-link aliases), and applies
private `0700` root / `0600` lock permissions on Unix. The only permitted
nested order is `client-auth.lock` -> `client-config.credential.lock` ->
`client-config.lock`. `AppSession` holds authentication and then credential
ownership across reconcile, trust verification, the exactly-once remote
operation and its terminal local commit or revoke. The config lock is acquired
only for bounded repository steps. Network and credential-store calls may run
under the two outer operation locks, but never under the config lock.

Credential transactions use a separate, secret-free compact intent containing
generation digests, revisions and exact credential-reference topology. It does
not duplicate full config generations or contain credential values or
secret-derived hashes.
The intent is a crash-recovery state record under the cooperative-writer model,
not a cryptographic authenticity boundary.

Login is a single authenticated-session transaction across the canonical
config generation: identity, trust binding, optional local storage reference,
credentials and active selections appear together or not at all. For local
sessions SQLite storage is created first and then treated as a
recoverable projection; remote-only sessions publish no storage reference.
The current DB-free password slice accepts only an existing pinned connection,
preserves its storage binding, and records the canonical `/me.user_id` plus the
exact `Password` auth method on the credential profile. It rechecks bounded
prelogin data on canonical `/me.email` and requires exact salt, KDF parameters
and recomputed-fingerprint coherence before candidate publication.
Logout and refresh rejection use a symmetric credential-aware revoke rather
than editing metadata directly.

Native clients are offline-first replicas of server storages. Authentication
commits the account's KDF salt and parameters into Config v2; opening SQLite or
setting a master password never invents an identity. A fresh database contains
no storage or vault. First use is connect → authenticate → master password →
first sync. The sync owner creates or downloads the personal catalog and key.

`zann-client-sqlite::local_vault` owns selection across server replicas. Opening
selects a storage with a cached vault, in deterministic storage order; an empty
session selects the synced storage when its first catalog arrives. There is no
phantom Local storage or post-sync preference API. The selection getter returns
an explicit optional storage ID: before a first catalog it can be absent, while
operations requiring a replica still refuse a missing selection. Selection and
lock hold a write lease; cancellable item reads snapshot storage, vault, pool,
key and generation under a short read lease, release it before awaiting SQLite,
and reject completions from a superseded context. FFI consumes the typed payload
through `zann-ui-core` into one card projection without a JSON round trip.
Unlock checks a cached vault
key locally. A disconnected replica keeps its keys, items, pending changes,
exports, snapshots and verification without a server connection.

The forward SQLite migration removes empty legacy local-only storages and
refuses any with vaults, items, history or pending changes. Historical migration
checksums remain unchanged. See the [cutover guide](migrations/server-first-clients.md).

A device that holds no vault has nothing local to check a master key against,
and its first sync binds the key's fingerprint to the connection. So when such
a device is signed in to a server, unlocking or creating the master password
first checks the derived key against the account's personal vault keys
(`AppClient::verify_account_key`) and stores nothing on a mismatch. That first
unlock needs the server; every later one is checked locally.

`AppClient::sync` enforces the same rule for every caller. A connection with no
`expected_master_key_fp` first runs the sync up to the catalog and binds the
key only once the catalog proves it: the key opens every published personal
vault key, or this device publishes the account's first one through the
server's initialize-once CAS. A refused key fails the sync with nothing bound
and no catalog state kept, so of two new devices racing with different master
passwords only the one whose key the account now uses binds. A server without
personal vaults wraps nothing with the key and binds it without proof. The
sync then runs on a fresh store lease under the newly bound config generation.

Before an existing refresh secret is read or sent, `AppSession` probes the
canonical endpoint and verifies the exact stored address, server identity and
fingerprint binding. In protocol v1 the fingerprint is unsigned TOFU metadata
observed through the configured transport, not part of the signed identity
proof. A refresh is dispatched at most once. Once dispatch may have happened,
a timeout, transport loss, 5xx response, oversized/truncated body or invalid
success response is an ambiguous outcome: it is never retried automatically,
and the anchored local profile is revoked so restart cannot replay the old
refresh credential. A successful refresh rotates only access and refresh
credentials against the original profile anchor; any service account
credential id and secret in the same profile are preserved.

The live operation guards and future-drop handling do not cover process death:
`SIGKILL` releases the operating-system locks and destroys the future without a
terminal local commit or revoke. `AppSession` therefore writes
`client-auth.intent.json` before auth dispatch. Version 1 covers refresh/logout;
version 2 adds password login with fresh credential-ID reservation and an exact
source-or-absent profile anchor. Both are bounded to 64 KiB and 256 JSON nodes,
reject duplicate/unknown/future fields, are bound to the canonical repository
root, and contain no credential values or secret-derived hashes.
Its non-clone live ownership token binds transitions to the digest of the exact
journal bytes and operation id. State moves from `armed` to
`candidate_prepared` only after fresh-id validation/absence preflight and before
the normal credential journal or credential-store writes.

Restart holds authentication then credential ownership, validates the auth
intent before any credential-store call, reconciles restore/credential state,
and classifies the primary again. For refresh/logout an exact source is
journal-revoked. For password login an exact source or originally absent
profile is abandoned without deleting reserved or source credentials. An exact
committed candidate is preserved and an absent target is accepted as terminal;
any other state remains a typed recovery conflict with no auth retry. A
candidate marker without a credential journal never authorizes deletion of its
fresh ids. Public credential writers, initialization and restore fail closed
while recovery is pending, while read-only snapshots remain available.

The secret-free login intent cannot recover a refresh token returned immediately
before `SIGKILL`; that narrow remote orphan remains valid only until server TTL.
Closing it requires a protected durable `must_revoke` secret or a server
operation/idempotency handle. Live compensation failures are surfaced as an
unknown remote outcome. The pre/post prelogin comparison also narrows, but does
not cryptographically eliminate, KDF races until the server authenticates KDF
identity in the login or `/me` response.

Verified-binding construction and bearer access remain internal to the shared
transport/session boundary. Explicit trust replacement is a separate decision;
`AppSession` does not infer it from an auth response.

The filesystem protocol assumes a local filesystem and cooperative writers
running as the same OS user. The repository makes its root private and rejects
static symlink/non-regular targets, but it is not a sandbox against a hostile
same-UID process. That stronger boundary would require capability-directory,
directory-relative no-follow opens and renames on every supported platform.

Canonical v2 accepts only registered, versioned client namespace schemas; it
does not expose a raw JSON writer or flattened extension bag. Unknown
non-security legacy extensions remain in the digest-pinned legacy source and
only their paths are recorded for a future migration. Unknown KDF or credential
profile fields fail closed because silently ignoring them could change secret
derivation or token semantics. Credential references are private repository
state: a caller cannot inject one through a connection metadata update, and a
credential lifecycle transaction must store, read back and bind a secret before
publishing its reference. Its durable intent contains only validated config
generations, credential IDs and digests—never secret values or secret hashes—so
a crash between the OS-store write and config publish can be reconciled after
restart. OS credential calls run outside the config lock, and cleanup rechecks
all durable generations before deleting an ID.

Old keyring entries have no revision marker, so their later mutation cannot be
proven from the file digest alone. A consumer is not activated on v2 until its
auth and refresh paths have also stopped writing the legacy keyring and config.
Rollout is therefore vertical per consumer, not a read-path-only switch.

All JSON inputs are bounded and reject duplicate keys before typed decoding.
Migration also enforces semantic count and string limits and validates the
complete canonical candidate before invoking a credential backend. Persisted
KDF parameters are checked by the same bounded policy used immediately before
`zann-crypto` performs the computation.

An endpoint's canonical address and trust identity cannot be changed by a
generic metadata update while credentials are bound to it. Equivalent URL
spellings share one trust key, and once an endpoint has a pin, an unpinned alias
cannot downgrade it. Retargeting is an explicit credential-aware operation.

## Contracts and compatibility

- Persisted and wire formats have explicit versions and migrations.
- Writers use atomic replacement and the appropriate cross-process lock.
- Readers preserve unknown namespaced data when another client may own it.
- Crypto compatibility is protected by golden fixtures, not implementation
  duplication. Per [`ADR 0009`](adr/0009-crypto-format-lifecycle.md), Pre-GA
  refines a single `v1` envelope in-place (with golden tests acting as CI
  tripwires against accidental drift and intentional changes gated on lossless
  plaintext export/import); starting at `v0.Y`, `v1` becomes strictly
  append-only (`BLOB_VERSION = 2` for new formats, retaining `v1` decryption).
- Key rotation and re-wrapping operations MUST enforce `Decrypt-Before-Commit`
  (trial-decrypting new ciphertexts in memory before committing), and local
  SQLite upgrades MUST snapshot existing databases before running pending
  migrations. These are required hardening targets; implementation gaps are
  recorded in [`ADR 0009`](adr/0009-crypto-format-lifecycle.md#implementation-status).
- Public application APIs return typed results and stable error kinds.
- Breaking contract changes include migration notes and conformance fixtures.

## Testing and enforcement

Shared behaviour is tested once at its owner and through each consumer adapter:

- unit and property tests for domain and crypto invariants;
- golden tests for crypto, config migrations and protocol serialization;
- DB-backed auth and sync tests for final state, not log text;
- flow tests for timeout, cancellation and stale async responses;
- conformance tests through CLI, COSMIC and Apple/FFI adapters;
- exact-feature compile/tests plus dependency-closure checks for every thin,
  non-default client surface;
- dependency and source guards for forbidden implementations in shells.

A change to a shared contract is not mergeable unless all affected consumers
build and their conformance tests run. Full compositor/UI tests may remain
selective, but headless client-adapter checks are mandatory.

## Change process

1. Locate the capability owner in the capability map.
2. Add or change the canonical implementation and its contract tests.
3. Migrate every affected consumer using typed adapters.
4. Remove replaced code and its migration exception in the same change series.
5. Update the map or add an ADR before introducing a new layer or owner.

The exception process and Definition of Done are specified in
[`architecture/capabilities.md`](architecture/capabilities.md).

The server-oriented CLI uses the bounded `zann-client::server` capability with
`remote`, Config v2 and the thin OS credential-store adapter. It has no SQLite
or FFI dependency. Shared item wire responses live in `zann-core::api::items`;
transport, service-token exchange and endpoint identity verification remain
inside `zann-client`. Interface code owns terminal trust confirmation only.

## Account epoch and recovery foundation (#30)

[The first recovery slice](architecture/recovery-foundation.md) adds epoch-stamped
interactive session issuance/admission, exact refresh CAS, bounded transactional
recovery persistence and operation-scoped native intents through the existing
Config/CredentialStore owner. It does not expose recovery HTTP, passkey RP or
E2EE unlock. Password/OIDC session issuance shares one transaction owner; machine
and direct IdP authority retain explicit separate policies. Crypto/data formats
and local device roots do not change. Later slices must add verified recovery
authorization, RP/grant handling, protected mutation epoch checks and proof-gated
completion before enabling a consuming endpoint.
