# Client capability ownership

This document is the normative ownership map for code shared by Zann clients.
It complements [the client architecture](../Architecture.md) and
[ADR 0001](../adr/0001-shared-client-core.md).

The key words **MUST**, **MUST NOT**, **SHOULD** and **MAY** are requirements for
new code. Existing violations are allowed only when listed in the migration
exception ledger below.

## How to use this map

Before adding client behaviour:

1. Find the capability in the map.
2. Change its canonical owner.
3. Expose a typed API or extension point.
4. Keep the consuming shell limited to translation and platform execution.
5. Add owner tests and consumer conformance coverage.

If no row fits, update this document and, when the new boundary is material,
write an ADR before implementation. Creating a second implementation in a shell
is never the default extension mechanism.

An **owner** controls policy and invariants. A **consumer** calls the owner. An
**extension point** is an injected port or declarative data contract; it does
not transfer ownership to the adapter.

An owner written as `crate::module` is also the required target namespace. If
that module does not exist yet, its existing code is migration debt; the name
does not authorize another temporary implementation.

## Capability map

| Capability | Canonical owner | Consumers | Allowed extension points | Forbidden locations |
|---|---|---|---|---|
| Domain models and policy | `zann-core` | server, `zann-client`, presentation | domain ports, newtypes, pure policies | UI frameworks, HTTP clients, database rows and OS paths in `zann-core` |
| Website origins, login matching and fill admission (#198) | `zann-autofill` | `zann-ui-core` editor; daemon, Chromium WASM adapter and future passkey/native autofill adapters | browser/OS-observed URLs, per-website match modes, reverse index of exact URLs, origins, domain grants and regex candidates, per-login regex budget, SSO and Never origin vetoes, best admitted match quality, digest-pinned PSL/equivalences | hostname/PSL/regex matching in shells; network fetching; treating page-supplied origins or gesture booleans as authenticated authority |
| Passkey eligibility | `zann-core::item_policy` | local persistence, server-readable payload admission, headless registration and presentation | personal scope + client encryption, ceremony-managed item type | shared passkey writes or shell-local eligibility rules |
| Syncable passkey ceremonies (#200, ADR 0006) | `zann-passkey` | future browser/OS provider adapters (#293/#294), backup exchange (#292) | bounded typed requests, `none` attestation, COSE EC2, immutable assertions, zero counter and BE/BS; RP admission via `zann-autofill::RpId` | storage/runtime/UI IO, mutable assertion payloads, page-supplied origin/presence authority |
| Passkey portability (#292) | `zann-passkey::exchange` (CXF/Bitwarden/KeePassXC codecs); `zann-client::passkey_exchange` (regular-file admission/conversion); `zann-client-sqlite::local_vault::passkey` (explicit local targets) | COSMIC, Apple via FFI, offline CLI | bounded duplicate-free JSON/XML, zeroizing protected metadata, PKCS#8/explicit COSE, fresh step-up for native plaintext export, one SQLite creation transaction | shell parsers, shared-vault passkeys, secret-bearing DTOs, signature counters, historical/revoked XML credentials |
| YAML decoding and redacted diagnostics | `zann-yaml` | server settings and policies, `zann-client::delivery` | callers own file access, schema and validation | duplicate or merged keys, multiple documents, raw parser messages in logs |
| Duplicate-free JSON budgets | `zann-core::bounded_json` | Config v2, passkey exchange | explicit node/member limits; caller owns byte bounds | duplicate config/parser implementations |
| Private streaming output | `zann-client::private_output` | native authorized backup/CXF, offline file conversion | fresh 0600 sibling, seal/fsync, atomic rename; native caller owns final authorization lease | stdout private keys, shell serializers, plaintext archive staging |
| Local atomic item batches | `zann-db::services::PreparedItemBatch` | ordinary creation, native external exchange | bounded type-indexed reads, one item/history/pending writer, awaited commit | parallel import CRUD implementation, partial imports |
| Item trash and permanent deletion | `zann-client::app::local::TrashAction` | Apple and COSMIC confirmation, UniFFI, SQLite local vault, sync engine, server sync service | scoped revision checks, atomic local selection changes and pending intents, confirmed deletion snapshots, terminal purge generations | unscoped purge, restoring an erased payload, advancing the pull checkpoint on push |
| ES256 passkey keys | `zann-crypto::es256` (`passkey` feature) | `zann-passkey` | zeroizing P-256 keys, PKCS#8, DER signatures and SHA-256 | P-256 dependencies in default crypto features; shell signing implementations |
| Authenticated local browser session and pairing (#199) | `zann-daemon::engine`, composed over `zann-client::app::local::LocalVaultService` | native desktop composition roots and the native-messaging bridge | native-only one-time-code issuance and revocation via `DaemonControl`; bounded PAKE enrollment; signed, Noise-encrypted origin-scoped query/fill/save protocol; private atomic identity/pairing store | browser access to unlock, code issuance, revocation, vault keys, arbitrary fields or SQLite; UID-only authorization; a second unlocked vault created for IPC |
| Browser payload reads and atomic delivery | `zann-client::app::local` (port), `zann-client-sqlite::local_vault::browser` (native adapter), `zann-db::{services::browser,sqlite_watch}` (bounded persistence and OS notifications) | local daemon | 1024-candidate match directories and revalidated 32-label pages, one cancellable worker per active selection for initial scan and event-driven journal updates, in-memory matches with public metadata, opaque index revisions and one-shot invalidation signals, ciphertext-bound matcher reuse after fresh fill reads, selection-bound opaque cursors, context lease covering the delivery callback | per-result item lookups; unmatched item IDs in wire cursors; delivery after lock/selection completes |
| Local IPC signatures and encrypted channel primitives | `zann-crypto::{ipc_signatures,ipc_transport,ipc_pairing}` | shared `zann-client::browser_ipc` protocol; browser WASM adapter | Ed25519 identities; opt-in standard Noise NK transport and SPAKE2 code exchange/confirmation | custom signature/KDF/cipher implementations in the bridge or native UI; using vault/master keys as channel identities |
| Native-messaging framing and browser registration | `zann-client::native_messaging` (framing), `zann-native-host` (stdio/socket adapter and explicit installer) | Chromium/Firefox | private launcher with an explicit resolved client root; one explicit extension ID per manifest | host crypto, session state, vault/database dependencies, implicit HOME or wildcard extension allowlists |
| Browser wire model and single-flight authenticated client | `zann-client::browser_ipc` | daemon and `zann-browser` WASM edge | strict shared DTOs, channel-bound code bootstrap and durable server pin, exact sequences, Noise, poisoned invalid states; `LoginSearch` owns bounded directory traversal and progressive validation of ranked pages | shell copies of transcripts/DTOs/search continuation policy, silent pin replacement, automatic replay after ambiguous dispatch |
| Chromium page integration (#25) | `apps/extension` (thin MV3 toolbar/inline surfaces), `zann-browser` (WASM projection) | explicit toolbar action; field chooser on individually granted hosts or all HTTPS sites by opt-in | Chrome-owned optional host grants/registrations; browser-observed top/document IDs and iframe ancestor origins; isolated bounded DOM adapter with per-step revalidation and username-only actions; extension-origin chooser with session-bound runtime ports and one observed, in-memory login list per active document; native-issued one-time-code pairing; transient toolbar save review | login window/page message bridges, default host grants, wildcard passkey admission, automatic fill/capture/submit, persisted passwords/drafts/results, cloud/vault crypto in JS |
| Successful browser autofill usage and ranking | `zann-client::browser_ipc::usage` | popup and inline through `zann-browser`; Chrome profile storage adapter | versioned bounded MRU of opaque IDs; exact/origin/domain/equivalent/pattern quality before recency; transient tab-scoped step hints through the same ranker; durable updates only after password or OTP insertion; identity-serialized local storage | shell ranking copies, URL/title/password histories, `storage.sync`, vault mutations, usage on query/release alone or failed insertion |
| Account-private site icons | `zann-client::sync` for replication, `zann-db::services` for the local projection | authenticated devices of one account, paired browser pages and native item lists | 16×16 RGBA8 from the Chrome profile, account-and-vault-scoped replication, vault-keyed local host index | fetching site URLs, sharing icons with other vault members, modifying login revisions or using icons to authorize a match |
| Custom item icons | `zann-core::item_icon` | `zann-ui-core` draft and projection, `zann-db` previews, Apple and COSMIC pickers and native displays | fixed 96×96 straight-alpha sRGB RGBA8 in encrypted payload extra, normal item revision and sharing rules, precedence over automatic artwork | file paths, original files or image metadata in payloads, host cache mutation, browser fill authority |
| Website icon import | `zann-client::app::website_icons` | `zann-ui-core` draft origin, `zann-ffi` projection, Apple and COSMIC editor pickers | explicit public HTTPS origin fetch, same-origin discovery, bounded decoding and ranking, normalized `ItemIcon` candidates | automatic network access, vault credentials, browser cache changes, edits to login websites |
| Public login list filtering and window projection | `zann-ui-core::{filter::TextQuery,login_list}` | `zann-browser` metadata projection; popup and inline through shared `apps/extension/src/login-list.js` | case-insensitive public title/username substring filter; stable ranked indices; bounded visible row windows; toolkit-owned geometry/keyboard/focus | JS filtering copies, secret-field search, new origin matching or native release authority, persisted queries/results |
| Desktop browser passkey provider (#293) | `zann-client::browser_ipc::{passkey,passkey_options}` (bounded wire/admission), `zann-daemon::engine::passkey` (single-use tickets), `zann-client::app::local` / `zann-client-sqlite::local_vault::browser_passkey` (ceremony custody), `zann-db::services::passkey` (indexed lookup) over `zann-core::item_policy::passkey_rp_projection` (public RP projection) | opt-in Chromium documents through `zann-browser` | privileged document/ancestor origin, extension-only trusted confirmation, channel/selection-bound tickets, personal-only atomic create, immutable assertions; UP-only verification policy | signing keys or chooser metadata in page messages; silent assertions, inferred UV, cross-origin frames, exclusive global proxy, replay after ambiguous dispatch |
| Browser website linking | `zann-daemon::engine::website` review, `zann-client-sqlite::local_vault::browser_link` adapter, `zann-autofill::link_origin` rules, `zann-db::services` snapshot edit | paired toolbar search and explicit confirmation | bounded active login paths, opaque channel-bound choice, selected vault and item revision, origin-only password or SSO rule | page or inline requests, field values in results, duplicate or widened existing rules, automatic fill |
| Browser login capture | `zann-client::app::local::browser_save` port, `zann-client-sqlite::local_vault::browser_save` adapter, `zann-db::services::create_item` persistence | paired explicit save gesture | current-selection generation, typed bounded login, origin-only website, atomic item/history/pending create through canonical owner | browser target selection, overwriting existing entries, retaining URL queries or arbitrary field writes |
| KDF, encryption and payload integrity | `zann-crypto` | server and application services | reviewed algorithms, NFC password derivation, payload-version admission and verified key/rotation ciphertexts | implementations or algorithm wrappers in CLI, COSMIC, `zann-client`, `zann-ffi` or `zann-db` |
| Database persistence | `zann-db` | local application/session services | repository transactions, migrations, streaming readers/writers | SQL and database rows in shells, flows, presentation or protocol |
| Recovery auth secret generation (#30) | `zann-crypto::recovery` | restricted recovery, staged native code issuance and server admin reset | OS entropy, zeroizing 48-character codes/256-bit resume tokens, strict purpose-bound encoding/hash | shell generators, personal-key derivation from server codes, secret Debug/argv/logs |
| Account epoch and recovery persistence (#30) | `zann-db::repo::{sessions,recovery}` over `zann-core::recovery`; server `domains::auth::service::issuance` | password/OIDC/passkey/registration session paths and verified recovery service | account-row serialization, epoch/refresh CAS, fixed state/receipt/quota storage, bounded maintenance | raw session inserts, unconditional refresh rotation, treating storage as code/RP verification or HTTP recovery authority |
| Native recovery intents (#30) | `zann-client::config::v2::{recovery,account_requests}` | canonical `app::account_access` flow; `CredentialStore` adapter | verified target binding, root/purpose-bound credential references, put/read-back before private intent, monotonic status, prepared-only discard | shell journals or trust proof construction, plaintext credential files, post-dispatch secret deletion without completion proof |
| Account passkey RP and recovery authority (#30) | `zann-server::domains::auth::account_access`; bounded repositories in `zann-db::repo::account_access` | dedicated HTTP routers and privileged admin reset | exact configured RP/origins through canonical `zann-autofill::RpId`, UV/resident ES256 RP verification, epoch guards, activation fence, fixed slots and sanitized receipts | shell/server E2EE derivation, anonymous row growth, recovery authority in ordinary bearer routes |
| Account custody and PRF grants (#30) | `zann-crypto::account_access` and `signatures` | native `zann-client::app::account_access`, server public-proof verification | typed custody proofs and verified XChaCha20 wrapping; separate IPC identity | PRF or account key on server, deriving a key from WebAuthn signature, root-wide unlock |
| Native passkey account workflow (#30) | `zann-client::app::account_access`, journaled session owner; shared Connect policy in `zann-flows::connect` | COSMIC and SQLite local adapter | injected account-ceremony provider, opaque bootstrap, independent DeviceUnlock, verified account-key publication, closed public request journals | shell HTTP, token/key exports, generic JSON config writers, implicit Auth-only downgrade |
| Chromium account ceremony bridge (#30) | `zann-daemon::account_access` and `engine::account_access`; `zann-client::account_access` port/wire | private Chromium account page and COSMIC native capability | native-selected pairing, exact Noise channel, private document/window admission, browser UV/PRF adapter | website access, browser-initiated native operations, grant signing or recovery authority in JS |
| Credential storage implementation | `zann-keystore` | `CredentialStore` adapter | `keyring-core` with Keychain, Credential Manager and Secret Service stores | direct keyring calls in shells; credentials in config or logs |
| Device unlock password and account keyring | `zann-client::app::unlock` and `app::account_keys`; persistence adapter in `zann-client-sqlite` | native shells and FFI | independent password KEK, stable device root, origin-bound personal/cache envelopes, authenticated shared-only enrollment, verified CAS, canonical sync proof/lease | password-derived account keys at startup; shell crypto; separate snapshot key files |
| Device unlock ports and hardware enrollment | `zann-keystore` | `zann-client-sqlite::local_vault` via injected `Keystore` and `HardwareAuthenticator` | platform adapters; opt-in test fake | raw HID calls or unlock policy in shells |
| Credential lifecycle and port | `zann-client::credentials` | remote auth and application session | injected `CredentialStore`, clock and revocation policy | token refresh/selection/serialization in CLI, COSMIC or FFI |
| Account replica identity ([ADR 0011](../adr/0011-account-scoped-replica-bindings.md)) | `zann-client::config` and `app::connections` | native Connect, account selection, SQLite, FFI | profile-scoped storage/key fingerprint, canonical subject, exact generation lease, explicit Add/Reconnect | per-URL cache takeover, email/active-profile account inference, endpoint aliases for extra accounts |
| Paths and persisted client config | `zann-client::config` | all client shells and application services | injected `ClientPaths`, storage backend, versioned migration | independent writers for shared config; implicit home lookup below the composition root |
| Server wire contracts | `zann-core::api` **(interim)**; `zann-protocol` **(planned)** | server handlers and the private `zann-client` transport | additive/versioned serde DTOs and explicit compatibility adapters | local wire DTOs, route strings or response decoding in client shells; transport or persistence in protocol types |
| Remote transport, auth and server trust | private `zann-client::http` (shared TLS policy) and private transport; public bounded `zann-client::probe`, `zann-client::secrets`, `zann-client::server` and `zann-client::session` capabilities | CLI and application sessions | HTTP transport, system trust with a TLS 1.2 minimum, explicit OIDC loopback/application callback transport, clock and cancellation | `reqwest`, bearer headers, endpoint paths, fingerprint, callback validation or OIDC policy in shells and FFI |
| Sync semantics | `zann-client::sync` **(active bidirectional surface)** | local application sessions | transactional repository port, private remote transport, progress/cancellation sink | cursor, merge, conflict, version and deletion policy in shells, FFI or presentation |
| Sync scheduling | `zann-client::sync::AutoSyncSchedule`, consumed through `zann-client::app::local` | COSMIC and FFI shells | caller-supplied monotonic `now`; the shell's timer and sync call | debounce, interval, unlock/lock or single-flight admission policy in shells or FFI; a scheduled sync starting or completing into a later unlock |
| Automatic local snapshot cadence | `zann-client::app::local::AUTO_SNAPSHOT_MAX_AGE_HOURS`, due/retention in `zann-client-sqlite::maintenance::snapshot` | COSMIC startup and Apple launch/foreground | native lifecycle opportunity and existing snapshot operations | independent cadence/retention defaults in shells; reliance on suspended mobile timers |
| SQLite sync persistence | `zann-client-sqlite` **(production adapter)** | native application composition roots | explicit `ClientPaths` plus one pre-resolved native SQLite file location, injected sync port, bounded projection proofs and atomic DB CAS | implicit active target selection, `HOME`/URI path derivation, unproved binding replacement, parallel replica registries or direct use from shells |
| Unlocked storage/vault context | `zann-client-sqlite::local_vault` | native application facade | key-verified selection and preferred vault, context read/write leases | key checks or preferred-vault policy in shells; implicit sync target after explicit selection |
| Cancellable local item reads | `zann-client::app::local::LocalVaultService::item_read`, implemented by `zann-client-sqlite::local_vault` | COSMIC and native item presentation through FFI | existing `SessionOperation`, coherent context snapshot, typed decrypted payload, lock/selection cancellation | JSON round trips for card projection; SQL or cancellation policy in shells |
| Authenticated application session | private `zann-client::session` owner, exposed only through `zann-client::app::AppClient` | COSMIC, FFI; future CLI adapter | `CredentialStore`, `ClientPaths`, clock, operation deadline and cancellation | constructing `AppSession` directly; password/OIDC login, trust, refresh, logout, token-selection and ambiguity policy in shells and FFI |
| Authenticated application composition | `zann-client::app` **(active native facade)** | COSMIC and FFI | injected `AppSyncStoreFactory`, `CredentialStore`, explicit `ClientPaths`, operation-scoped master key, progress/cancellation | exposing `AppSession`/`SyncEngine`, bearer access, ambient paths, mutable target/key maps or local orchestration in shells |
| Offline replica application use cases | `zann-client::app::local` (port), `zann-client-sqlite::local_vault` (native implementation) | COSMIC and FFI adapters | storage/credential ports, `ClientPaths`, clock and progress sink | local application orchestration in COSMIC screens, Apple views or `zann-ffi` |
| Connect flow | `zann-flows::connect` **(active)** | COSMIC directly; Apple through the pure `zann-ffi::ConnectFlowFfi` projection | canonical auth/trust executors, opaque native capabilities, typed effects, instance/operation/phase IDs and cancellation | method/registration, Back/Cancel and result-admission policy in shells/FFI; toolkit, runtime, filesystem or transport in `zann-flows` |
| Account recovery wizard (#30) | `zann-flows::recovery` **(active)** | COSMIC directly (Connect `Methods`/`Password`); Apple next through a pure FFI projection | opaque native preparation/handle custody, flow-local value projections of the server recovery view, typed effects, instance/operation IDs and cancellation | prepare/confirm/consume/retry/resume/enroll phase transitions, successor-code confirmation, candidate name/mode and busy/stopped/completed derivation in shells; old codes, confirmations or passwords held by `zann-flows` |
| Unlock routing, operation admission and lock timing | `zann-flows::unlock` **(active policy slice)** | COSMIC directly; Apple through pure FFI projections | four password phases, explicit enrollment hints, operation IDs, startup remembered admission, focus and idle policy | copied phase reducers, per-vault idle timers, stale unlock results reopening the UI |
| New-password policy and strength feedback | `zann-core::unlock`; `zann-ui-core::password` | native creation/change forms through Rust or FFI | NFC length and edge-whitespace validation; bounded value-free strength keys | trimming existing credentials, shell scoring or validation copies |
| Scoped local account forget and device reset | `zann-client::app::local`; `zann-client-sqlite::local_vault::recovery`, `zann-db::local::recovery` | native account recovery screens only | exact preview token/source, encrypted snapshot, unsent-data confirmation, reserved SQLite writer, canonical Config connection removal | browser IPC access; shell SQL; deletion before snapshot/source proof; remote encryption recovery promises |
| Categories, folders, filters, list titles/captions, item-detail projection and editor drafts | `zann-ui-core`; domain-only IDNA display titles use `item::display_item_title`; the list subtitle's payload fields are `zann-core::item_subtitle`, applied where `zann-db` decrypts a list page | COSMIC, Apple/FFI and future clients | canonical schema/catalogue data, translation and abstract-icon resolver; original title retained for identity and matching | category, ordering, masking/copy/reveal, TOTP parsing or list-title/caption policy in components or screens; payload decryption for list rows outside `zann-db` |
| Unlocked native vault search | `zann-core::vault_search` owns eligible payload sources, match evidence and relevance ranking (`SearchRanker`/`ItemSearchSortKey`), `zann-db::services` streams the selected replica with bounded top-K ranked pagination, `zann-ui-core::{Catalogue,filter}` resolves field labels, result captions and aligned client-side narrowing | COSMIC and Apple/FFI | all query terms must match the same item across metadata, visible field labels, unmasked login website hosts from `zann-autofill` and unmasked note fields; existing metadata FTS uses prefix matching. Results rank case-insensitive exact name, name prefix (shorter first), name word-start, secondary matches, then `updated_at`/`id` descending with opaque cursors. The local list applies optional modification-time bounds before payload matching, counts and pagination | searching other field values, persisting hosts, note text or field labels in a search index, returning note excerpts, shell-local search ranking copies |
| Native password/passphrase generation | `zann-ui-core::generator` | COSMIC directly; Apple and future non-Rust shells through `zann-ffi`; browser through `zann-browser` | explicit bounded options, shared defaults and separator catalogue; fallible OS entropy | alphabets, dictionaries, validation, RNG selection or default copies in shells/FFI; generated secrets in Debug/logs |
| Plaintext export authorization (#297) | `zann-client::app::local` (contract), `zann-client-sqlite::local_vault::export` (enforcement) | native clients and opaque FFI permits | fresh local factors; single-use 120-second, cancellable generation-bound permits; persisted strict policy and last-factor protection | path-only plaintext export; session unlock or remote login standing in for fresh confirmation; shell policy enforcement |
| Portable encrypted archives (#298, ADR 0017) | `zann-crypto::backup` (format), `zann-client::app::local` (port), `zann-client-sqlite::local_vault::encrypted_backup` (lifecycle) | native clients and FFI | authenticated bounded frames/header, independently verified recipient wraps; mandatory portable recipient; dedicated `zann-keystore::BiometricKeyStore`; generation/cancellation-bound handles; canonical reopenable import and dry-run | plaintext staging; biometric-only archives; DWK reuse; shell codecs or key derivation |
| Streaming backup/import/export use cases | `zann-client::app::local` (port), `zann-client-sqlite::maintenance` (native implementation) | native clients | `Read`/`Write`, explicit paths, progress and cancellation ports | file dialogs in shared services; parsing/encryption policy in shells |
| Privileged shared-server backup recovery | `zann-server::domains::backup`; bounded persistence in `zann-db::repo::ServerBackupRepo` | `zann-server export/import` CLI adapters | shared-only v1 JSON, explicit owner/confirmation, private files, snapshot paging and one atomic restore transaction | personal plaintext/keys on the server; parsing or encryption orchestration in CLI adapters |
| Runtime secret projection and delivery policy | `zann-client::delivery` **(active; composed by `app`)** | CLI, local daemon and deployment adapters | versioned value-free profiles, injected process launcher and atomic generation sink | resolved secrets in Nix evaluation/store, persisted profiles, argv, logs or audit events; profile resolution, collision or serialization policy in adapters |
| FFI interoperability | `zann-ffi` | non-Rust consumers | binding generation, runtime bridge and FFI-safe DTO conversion | domain, auth, sync, config, crypto or presentation policy in `zann-ffi`; Rust clients using FFI as their internal API |
| Platform interaction and rendering | each shell | that shell | clipboard, tray, biometrics, browser, file dialogs, terminal IO, toolkit icon mapping | platform APIs in shared domain/application/presentation crates |

The planned crates identify accepted extraction boundaries. Until they exist:

- shared Zann request/response DTOs live in `zann-core::api` until the
  serde-only `zann-protocol` extraction; server handlers and
  the private `zann-client` transport MUST import those types directly, cover them with
  golden serialization fixtures and MUST NOT copy them into a shell;
- new cross-client flow policy MUST live in `zann-flows`. Connect, account recovery and the shared unlock policy are active and
  have no shell-local migration exception. Remaining legacy flow fixes stay
  within MIG-006, add parity coverage and MUST NOT expand either implementation;
- local vault operations are exposed through `zann-client::app::local` and
  implemented by `zann-client-sqlite/local-vault`; the former transitional
  package has been removed;
- runtime secret delivery follows
  [ADR 0004](../adr/0004-machine-secret-plane.md) and
  [ADR 0005](../adr/0005-runtime-secret-delivery-profiles.md). Profile parsing,
  normalization, bounds and collision policy belong to the active DB-free
  `zann-client::delivery` slice and MUST NOT be copied into a shell or
  deployment adapter. Existing `run` and `materialize` remain migration inputs;
- a PR that introduces the planned crate updates the map from **planned** to
  **active** and adds dependency/conformance coverage.

COSMIC card reads consume the canonical cancellable `item_read` port and its
`app::local::{SessionOperation, SessionCancellationHandle}` controls, plus
`zann-ui-core::item_detail::project_payload_fields` for field order,
masking/multiline metadata and TOTP parameter extraction. Historical snapshots
use the field policy for their stored item type. Apple receives the projected
fields through `item_history_get`. Both desktops select the local history row
by ID and pass its previewed checksum to the shared restore operation.
Its detail screen retains translation and temporary reveal/copy state. COSMIC
has no direct `zann-crypto` dependency. The retired Tauri projection and
crypto copies have been deleted (#249).
The uncorrelated native `Loaded` and post-sync `DetailRefreshed` paths are
replaced by one operation-correlated card adapter; superseding a card or dropping
its screen cancels the core operation. This narrows MIG-006's legacy read path
without introducing another flow owner.

COSMIC sync feedback uses `zann-ui-core::sync_status` for state and action
policy and `app::local` for explicit storage selection, metadata and sync.
The shell keeps a bounded cache for the configured storages and renders a native
nonmodal popover beside the server selector. The former combined sync/list
worker and workspace sync-error banner are removed: network completion updates
only its source storage, and a separate list read must match the current
storage, vault and list revision. Native context switches remain available
during network work. This narrows MIG-006's uncorrelated sync completion path;
no shell sync, credential or recovery policy is added.

COSMIC consumes the durable catalog/page observer through a bounded metadata
relay and one correlated cache refresh, including the first vault selection.
The unlock-owned network call and separate final-sync cache loader are removed,
narrowing MIG-006 without adding sync or recovery policy to the shell. Keyboard
layout/Caps Lock observation and native shortcut bindings remain platform
interaction owned by COSMIC.

Category projections also supply empty-state creation actions (target type and
translation key); Trash supplies none. Shells render these actions and open the
shared editor draft rather than maintaining their own category-to-type tables.

The same field projection supplies an optional website action for explicitly
typed, unmasked HTTP(S) URLs without embedded credentials. Browser launch is a
separate user-invoked shell action; it never replaces copying the field value.

`zann-ui-core::item_editor` owns typed draft decoding, validation and payload
construction. The `zann-core::ItemTypeRegistry` in `schemas/item_types.json` owns field
templates, ordering and security profiles. COSMIC and Apple/FFI consume the
shared projections from `zann-ui-core`. Widget input and reveal state stay in each shell.
Window/tray execution stays in each shell, with the shared close-to-tray
default defined by `zann-ui-core::settings`.

Native editors use `zann-ui-core::generator` for passwords and EFF-wordlist
passphrases, applying a value only after successful generation, respecting the
shared field-masking policy and resetting temporary reveal. `zann-ffi` projects
options, defaults, bounds and typed failures without
implementing generation. The dictionary and its attribution ship in the binary;
generation has no network or persistence path. See the module's
[policy and attribution](../../crates/zann-ui-core/src/generator/README.md).
Server-managed machine-secret rotation remains a separate server capability
(`zann-server::domains::secrets::policies`), with configured class minima rather
than client editor preferences. The legacy Tauri syllable generator has been deleted (#249).

## Allowed dependency direction

### Shells and adapters

- CLI and COSMIC MAY depend on public `zann-client`,
  `zann-flows`, `zann-ui-core` and shared domain types.
- COSMIC and `zann-ffi` consume the canonical `zann-client::app` surface; a
  second compatibility client package MUST NOT be introduced.
- Target dependency edges are admitted by the machine baseline only when their
  required split exists. CLI -> `zann-client` is limited to explicit bounded
  capabilities with default features disabled; the current CLI selects only
  `remote`, whose dependency graph is free of `zann-db`, SQLite and local-vault
  migrations.
- Shells MUST NOT depend directly on `zann-db`, `zann-keystore`,
  `zann-crypto`, `reqwest`, `argon2` or `keyring` / `keyring-core` after their recorded
  migration exception is removed.
- `zann-ffi` MAY depend on the application, presentation and DTO crates needed
  to expose bindings. No shared Rust client MAY depend on `zann-ffi`.

### Application and presentation

- `zann-client` MAY depend on `zann-core`, `zann-crypto`, `zann-protocol` and
  `zann-keystore`; it MUST NOT declare `zann-db` or legacy-only dependencies.
- The remote-only `zann-client` feature MUST compile without `zann-db`,
  SQLite, local-vault migrations or a UI runtime.
- The `zann-client` `session` feature MUST compose `remote` and `auth-lock`
  explicitly and MUST compile and test without `zann-db`, SQLite,
  `zann-keystore` or `keyring` / `keyring-core`. The plain `config` feature exposes only config
  v2 and MUST remain free of `anyhow` and plaintext v1 config APIs.
  `os-credentials` is the boundary that may add the concrete secret-store adapter.
- The `zann-client` `sync` feature MUST compose `session` and `zann-crypto`
  explicitly while remaining free of `zann-db`, direct SQLx/SQLite persistence, `dirs`,
  `zann-keystore` and `keyring` / `keyring-core`. Its injected local port
  owns atomic persistence, but the engine owns validation, merge/delete policy
  and exact pending-aware CAS expectations. Push and pull pages are fully validated
  before local I/O; cursor and durable `last_seq` advance only in the page
  transaction. Shared plaintext is immediately encrypted for the local
  projection and receives a newly computed local checksum. Push conflicts are
  explicit, and initial shared snapshots use the same atomic checkpoint
  contract. Domain models in `zann-core` are persistence-free; SQLx decoding
  and JSON column envelopes belong to `zann-db::domain_row` and repositories.
  This graph exposes no database adapter or SQLite capability. Page transactions use owned
  terminal tasks so cancellation or caller-future drop after dispatch does not
  interrupt them. Runtime/process shutdown is recovered by reading the atomic
  `(cursor, last_seq)` checkpoint before any retry; an ambiguous live COMMIT
  result is surfaced as `CommitOutcomeUnknown` and is never blindly retried.
  Durable `CatalogCommitted` and `PageCommitted` progress is emitted only after
  validated commit receipts. Notices expose the local storage identity and
  counters, never item data. The native local port coalesces notices and
  publishes first-catalog selection outside the Tokio entry context under the
  existing key-identity/generation lease. FFI forwards metadata callbacks;
  shells coalesce bounded SQLite projection reads and preserve navigation.
  Catalog reconciliation requests exactly the first 200 entries with explicit
  offset and ascending order, and accepts only a short page (at most 199): a
  full page is treated as potentially truncated and causes zero reconciliation.
  This is a temporary fail-closed bound, not pagination. The service-account
  endpoint now applies the same complete-snapshot boundary: it reads at most
  one 200-row lookahead and returns `catalog_too_large` rather than a partial
  catalog. Accounts with 0--199 authorized vaults are therefore bounded and
  complete; supporting larger catalogs still requires a versioned
  cursor/snapshot and a stable total-order key in the server contract.
  Pull commits persist live items and ordinary tombstones with local `Synced`
  status. A tombstone carries `deleted_at`. Its most recent confirmed server
  history entry must be a deletion to open an empty tombstone. Ordinary history
  reconciliation MUST preserve local/UI, pending, rejected and conflict history.
  A terminal `Purge` (wire operation 5) removes the local item and all its history
  in the same transaction as the checkpoint. Its server generation contains
  no payload, history, attachments, labels or original path. Deploy the server
  migration and upgrade all syncing clients before issuing permanent deletes. The exact `VaultPayloadKey` derives the cache-key
  fingerprint carried by every item projection; a persistence adapter MUST
  echo that immutable value and CAS the vault's durable key binding in the
  same page transaction, including empty pages that only advance the
  checkpoint. It MUST NOT look up a possibly rotated key fingerprint after
  network validation.
  The SQLite schema keys vaults, items and history by `(storage_id, id)`, and
  item/history rows reference their vault through a storage-composite foreign
  key, so several configured connections sync into one database without
  identifier collisions and a reset or cascade never crosses a storage. A
  connection with more than one credential profile MUST still fail closed:
  its profiles share the connection's `storage_id`. A `NULL` vault key
  fingerprint may be bound only by a
  writer-serialized exact envelope/wrap CAS that proves the whole vault
  projection and checkpoint are empty.
  Each remote projection additionally stores one all-or-none Config v2
  generation proof: repository fingerprint, stable-target fingerprint,
  unsigned big-endian revision and exact content fingerprint. Only exact
  catalog reconciliation may claim an unbound generation, and only while all
  catalog key fingerprints and every item/history/pending/cursor row of that
  storage are empty. Pull requires an existing claim. Equal
  revisions require identical content, rollback and repository/target changes
  fail closed, and a newer generation advances in the same `BEGIN IMMEDIATE`
  transaction as its catalog or pull write. The adapter holds the async
  `SyncCommit -> Config` lease across the DB transaction so no config writer
  can publish a different generation between authorization and commit. A
  synchronous process-wide single-flight permit admits at most one catalog or
  pull payload across all adapter instances; contenders return `Busy` without
  spawning or polling the rejected payload. Each admitted mutation is
  synchronously dispatched to an owned Tokio task before its outer future is
  returned; caller cancellation detaches but does not abort the permit or
  lease/COMMIT critical section. The adapter depends only on Tokio's `rt`
  feature in production. A missing runtime fails before mutation, an observed
  task failure is `CommitOutcomeUnknown`, and runtime/process shutdown is
  recovered from the durable generation and checkpoint without blind replay.
  Before a local adapter keeps any projection state, Config v2 binds the
  connection's `expected_master_key_fp` through a repository-bound
  credential-profile anchor, and `AppClient::sync` binds an unbound
  connection only after the catalog proved the key (it opens every published
  personal vault key, or this device published the first one). Until then the
  adapter resolves the target with the key as a candidate: it may record the
  empty storage and generate and check that first key, and refuses every
  vault, item, history, pending and cursor read or write. The metadata CAS
  accepts only the canonical 12-lowercase-hex value, permits `None -> exact`
  once, treats `exact -> exact` as a no-write/no-revision idempotent result,
  and requires an explicit rebind workflow for every other
  existing value. It rebases only while endpoint, storage, account/auth,
  credential, expiry and the previously observed master-key binding remain
  exact; legacy arbitrary values stay parseable but cannot be silently replaced.
  Sync also requires an exact protected account binding and the verified
  `personal_vaults_enabled` capability before the first catalog request. A
  credential profile either carries both a canonical `/me.user_id` subject and
  its exact `AuthMethod`, or carries neither for legacy compatibility. Missing
  or mismatched local bindings fail before catalog I/O; identity email is never
  used as an authenticated account subject. If that verified capability is
  disabled, a catalog containing any personal vault fails before local catalog
  reconciliation.
- The `zann-client` `app` feature MUST compose `sync` without adding a database,
  filesystem implementation, UI or ambient-path dependency. Its active
  `AppClient` owns verified connection preparation, password/OIDC auth,
  refresh/logout and bidirectional sync composition. It accepts an injected
  lazy `AppSyncStoreFactory`, exact
  `ClientPaths`, explicit `SessionTarget` and an owned non-Clone master
  key; it MUST NOT expose `AppSession`, `SyncEngine`, bearer access, a mutable
  target/key map, or create/migrate/reset local state. Factory opening completes
  before authorization or network I/O and is raced against the operation's
  cancellation and deadline. A process-wide synchronous admission bound allows
  at most one facade pull before factory opening. After opening, the permit is
  owned by a private local-store wrapper and survives caller Drop through every
  detached catalog/page mutation and its post-commit check. COSMIC and FFI
  consume this facade. Its store
  factory is a trusted composition-root SPI because it receives the operation
  key, and pull futures require a Tokio runtime with the time driver enabled.
  Session and sync DTO/adapter ports remain public, but their orchestration
  owner types and entry methods are crate-private.
- `zann-client-sqlite` MAY depend on the clean `zann-client::app` SPI plus the
  narrow `ConfigRepository` generation-lease and binding surface,
  `zann-db` with SQLite, `zann-core`, `zann-crypto` and bounded runtime/value
  support such as `uuid`, `chrono` and `tokio`. It MUST NOT depend on
  `reqwest`, `dirs`, `keyring`, `keyring-core`, a UI crate or direct
  SQLx. Its production constructor binds one absolute `ClientPaths` root to an
  absolute, normalized, private, already-existing regular SQLite file; missing
  files are never created and injected pools remain test-only. The opener
  rejects symlink/non-regular sidecars and Unix hard links, caps the eager pool
  at one connection, and pins both filesystem identity and a migrated logical
  database UUID. SQLx cannot atomically no-follow-open a previously identified
  inode, so a malicious same-UID exact-clone swap remains outside this boundary
  and requires a private state directory. Its `AppSyncStoreFactory` owns one
  pre-resolved existing location and performs no config or network access.
  Initial personal-vault keys are generated by the adapter and published with
  a server-side initialize-once CAS. Explicit projection reset remains a
  separate unavailable recovery workflow.
- `zann-flows` MAY depend on pure domain/application data contracts. It MUST
  NOT depend on transport, persistence, an async runtime or a UI toolkit.
- `zann-ui-core` MAY depend on domain data and canonical schema assets. It
  MUST NOT depend on `zann-client`, persistence, transport or a UI toolkit.

### Domain, protocol and infrastructure

- `zann-core` MUST NOT depend on application, UI, transport, FFI or concrete
  infrastructure crates.
- `zann-protocol` MUST remain a lightweight serialization contract. It MUST
  NOT depend on reqwest, tokio, database crates, crypto implementations or
  client frameworks.
- Infrastructure crates MUST NOT select UI state, translate messages or own
  application workflows.

The dependency guard checks direct manifest entries, declared default-feature
behaviour and selected dependency features. CI then builds each resolved
consumer graph. Moving a forbidden dependency behind a feature does not satisfy
the boundary unless that feature is unavailable to the affected surface.

## Single-owner enforcement

The following markers in a shell are architectural signals and require either
removal or an exact migration exception:

- HTTP endpoint literals, bearer header construction and wire response parsing;
- direct `reqwest`, `argon2`, `keyring`, `keyring-core`, SQL or database dependencies;
- reading or writing the shared config filename outside `ConfigRepository`;
- KDF parameters, ciphertext envelope or checksum algorithms;
- sync cursor, version, conflict and deletion decisions;
- category membership, secret-field masking and field-order tables;
- branching on free-form error/status strings from a shared service.

Source guards are supporting checks, not the ownership definition. Renaming a
symbol or hiding code behind a helper does not make a second implementation
valid.

## Persisted-state rules

Shared client state MUST satisfy all of the following:

- a top-level schema version with deterministic migrations;
- one `ConfigRepository` writer using an atomic replace;
- a cross-process lock covering read/modify/write;
- mutation/patch APIs that reread the latest revision under the lock; a public
  whole-document `save` API is forbidden;
- preservation of namespaces owned by another client;
- explicit separation of shared connection metadata and client-private UI
  preferences;
- tokens and other credential material stored through `CredentialStore`, not
  in shared JSON;
- all paths resolved once at the composition root and passed as `ClientPaths`.

Config v2 uses `client-config.json`, a permanent sibling
`client-config.lock`, a single predecessor backup and a normally absent durable
restore journal. Legacy `config.json` remains a read-only migration source
until every old writer is retired. The v2 migration stores and verifies
deterministic repository- and source-bound credential references before its
atomic publish, records a digest of the legacy config and known-host files, and
fails explicitly if an older client later changes those files. The repository
binding uses the canonical config root so two concurrently used copies cannot
address the same global OS credential. Relocating a migrated root therefore
requires an explicit repository migration; clients MUST NOT silently
reinterpret its credential references at a new path. A future schema version
is not treated as corruption and MUST NOT be replaced from an older backup.

Authenticated account KDF identities live only in Config v2's
`account_identities`, scoped to connection and credential profile. Device unlock
has an independent KDF and random root. `zann-client::app::unlock` owns the
keyring policy, and `zann-client-sqlite::local_vault` persists its encrypted
record in SQLite metadata through `zann-db::local::MetadataRepo`. The device
password never derives account keys. Snapshots include the keyring inside the
same SQLite copy; restoring no longer writes an external Config identity.
See [ADR 0010](../adr/0010-device-unlock-account-keys.md) and [ADR 0012](../adr/0012-shared-only-account-cache-keys.md).
Shared-only keys are random local cache keys. Their authenticated origin cannot
initialize personal vault keys; enabling personal vaults requires explicit enrollment
in a fresh root while the old cache remains readable/exportable.

Scoped recovery first saves an encrypted SQLite snapshot without pruning prior
recovery copies. A pinned preview connection supplies `PRAGMA data_version` and
an exact bounded keyring source. `BEGIN IMMEDIATE` reserves the writer and checks
both before external side effects or deletion. Account forget retires only the
selected connection's sign-ins/trust pin through the existing Config journal,
then removes its local replica and key slot; other account keys and the device
password remain intact. Whole-device reset removes all local key slots/cache and
disarms remembered unlock, retaining Config sign-ins and preferences. Remote data
is never changed. An external commit failure can leave a disconnected encrypted
replica; retry is explicit, and no failed reset is reported as successful.

Recovery rotates the database instance UUID in the deletion transaction. Every
ordinary pinned SQLite pool installs connection-local TEMP write guards over all
local tables, capturing its original UUID once per pool, including replacement
connections. An old pool cannot mutate a reset database; missing identity fails
closed. Only explicit unpinned maintenance can rotate identity. TEMP guards do not
enter snapshots or change the persisted schema. A separate pinned identity probe
keeps native cancellation/status independent of a fully occupied worker pool.


If the primary is absent while the predecessor backup exists, initialization
MUST stop for explicit recovery; it MUST NOT create defaults or remigrate
legacy state. A recovered revision must be newer than the potentially lost
primary generation. Credential references produced by migration are bound to
the source digest so a rejected attempt can leave only an unreachable orphan,
not poison a retry. Every client claims its own legacy projection atomically.
Canonical writers accept only registered, versioned namespace schemas; raw
JSON namespace/extension writers are forbidden. Unknown non-security legacy
extensions stay in the digest-pinned source and only their paths may be
recorded in canonical state. Unknown KDF and credential-profile fields MUST
fail migration rather than be ignored. Credential references are published
only by a repository transaction that stores and verifies the secret first. A
two-valid-generation restore MUST be recoverable idempotently from its durable
journal after every crash point.

These locking and atomicity guarantees cover cooperative writers on local
filesystems. The root MUST be private and static symlink/non-regular targets
MUST be rejected. Isolation from a hostile process with the same OS identity is
out of scope unless all filesystem operations move behind a platform-specific
capability-directory boundary.

Config mutation, credential lifecycle and authentication operations share one
file-lock implementation and three fixed, permanent targets:
`client-config.lock`, `client-config.credential.lock` and `client-auth.lock`.
Lock files MUST remain empty; callers cannot select an alternate filename.
Acquisition verifies that the current path and opened handle identify the same
regular file, rejects Windows reparse points and Unix hard-link aliases, and
uses private Unix root/file modes. The global nesting order is authentication
operation -> credential operation -> config. Code holding the config lock MUST
NOT call the network or a credential backend; code already holding a credential
or config lock MUST NOT acquire the authentication lock.

Every JSON source MUST be byte- and structure-bounded and reject duplicate
keys before typed decoding. Semantic migration limits MUST be checked and the
complete canonical candidate MUST serialize within its bound before any
credential backend call. KDF parameters MUST satisfy the shared
`zann-crypto` resource policy both when persisted state is accepted and when
the computation is executed.

The concrete OS adapter is the opt-in `zann-client` `os-credentials` surface;
the plain `remote`, `config` and `session` surfaces MUST remain free of
`zann-keystore` and platform keyring dependencies. It MUST select only
`zann-keystore/secret-store` with default features disabled; remembered-unlock,
FIDO and raw-HID dependencies are forbidden from that closure. Canonical
credentials use the logical service `zann` and account
`credential:v2:<CredentialId>`. `zann-keystore` maps that tuple into a
versioned, injective physical namespace which is disjoint from every legacy
`zann` / `dwk` entry. On Windows the physical TargetName is canonical
lowercase-hex with explicit UTF-8 byte lengths and is selected through
`Entry::new_with_target`, so Credential Manager's case-insensitive lookup
cannot alias two logical tuples. Linux and macOS use separate versioned,
injectively encoded service and account components, so backend-specific
matching rules cannot collapse two logical tuples there either.

Legacy CLI migration uses a separate read-only compatibility port; generic
`SecretStore` cannot select, rewrite or delete a legacy entry. That port reads,
but never rewrites or normalizes, service `zann-cli` accounts named
`access::<context>::<profile>` and `service::<context>::<profile>`.
Because that historical delimiter is non-injective, an external lookup MUST
fail closed when either component itself contains `::`; an inline legacy value
may still be migrated without consulting that ambiguous account. On Windows,
potential external accounts MUST be ASCII, all case-fold-equivalent logical
accounts MUST be rejected before the first OS read, and the compatibility
reader MUST verify the exact stored TargetName and account metadata before
returning a value. An inline value does not consult the case-insensitive legacy
reader.
Backend namespace and value limits MUST be preflighted for the complete bundle
before its first write.

Credential replacement uses the secret-free
`client-config.credential-intent.json`. The durable intent is written before
the first secret mutation and records bounded source/candidate generation
digests, revisions, exact credential topologies and proven credential-ID
ownership; it never contains full config generations, credential values or
credential hashes. Digests identify repository state under the documented
cooperative-writer boundary; they are not an authenticity claim. Recovery MUST
preserve every ID referenced by the primary, backup or restore target, and may
delete only IDs whose provenance is proven by the intent. No config lock may be
held while an OS credential port can block or prompt. An in-flight credential
intent blocks unrelated mutations and restore; a committed, bounded cleanup
intent may survive metadata rotations until its candidates are durably
unreferenced and deleted. If that bounded cleanup queue cannot make progress,
new credential writes fail before touching the credential backend.

A network refresh resolves a short-lived, repository-bound
`CredentialProfileAnchor` for an explicit connection/profile pair before it
reads the old refresh credential. The anchor contains no secret and binds the
canonical endpoint trust/storage tuple plus the exact profile credential ids
and expiry state. Commit compares those fields against the latest config under
the lock instead of using the global revision as a profile lock, so unrelated
client namespaces, metadata names, other profiles and active-profile selection
may advance while the network request is in flight. `Preserve` retains the
latest active selection; it does not restore the selection observed before the
request. A same-revision byte rewrite is still an ABA/content conflict, and an
anchor from another canonical root is never reusable.

`AppSession` MUST hold the root-scoped authentication operation lock and then
the credential operation lock from reconcile and anchor resolution through
trust verification, the remote operation and its terminal commit or revoke.
The config lock remains an inner, short-lived repository detail and MUST NOT be
held over a credential-store or network call. Endpoint trust is verified
against the anchor before reading or transmitting a refresh secret. Protocol
v1 fingerprints are unsigned TOFU metadata observed through the configured
transport; they MUST NOT be described or consumed as part of the signed server
identity proof.

Refresh dispatch is exactly once. Any result after possible dispatch that
cannot prove acceptance or rejection—including transport loss, timeout, 5xx,
oversized/truncated content or an invalid success document—is ambiguous and
MUST NOT be retried automatically. The anchored profile is revoked before the
operation completes so restart cannot replay the old refresh credential. On a
valid response, the anchored transaction rotates only access and refresh
credentials; service-account credential ids and values in a mixed profile MUST
be preserved.

Authentication and credential locks serialize live cooperative processes; they
do not make an in-flight remote dispatch durable across process death. Future
drop handling is necessary but is not sufficient for `SIGKILL`. The shared
owner now writes bounded, secret-free `client-auth.intent.json` before an
exactly-once auth request can be dispatched. Version 1 covers refresh/logout;
version 2 adds DB-free password login on an existing pinned connection. Both
are limited to 64 KiB and 256 JSON nodes, reject duplicate keys, unknown fields
and future versions, and bind operation id, endpoint, exact source topology and
config digest to the canonical repository root. They contain no credential
value or secret-derived hash.

The durable state is `armed` or `candidate_prepared`. Startup MUST validate the
intent before any credential-store operation, reconcile the normal credential
journal, reread the unchanged auth intent and then classify the primary. An
exact source is revoked through the credential journal, an exact committed
candidate is preserved, and an absent target is accepted as revoked. Any other
state remains `RecoveryRequired`; it does not retry auth or claim local revoke.
Only terminal commit/revoke proof may clear the intent and fsync its parent.

Password-login v2 reserves and absence-preflights a fresh access/refresh pair
before arming. Restart abandons an exact source or originally absent profile
without deleting reserved/source ids, preserves an exact committed candidate,
accepts an absent target, and retains every conflict. After a successful POST,
canonical bounded `/me` must prove `Internal`/`Password` and supplies the stable
UUID account subject. A second prelogin on `/me.email` must exactly match the
pre-dispatch salt, KDF parameters and recomputed fingerprint before candidate
preparation; the canonical email is published only with that proof.
This closes observable account-creation/password-rotation races but is not a
cryptographic server binding: a future protocol version SHOULD include KDF
identity in an authenticated login or `/me` response. Likewise, because the
secret-free intent cannot retain a returned refresh token, `SIGKILL` after a
valid login response but before candidate publication can leave a remote
session until server TTL. Durable compensation requires either a protected
`must_revoke` secret slot or a server operation/idempotency handle and is
accepted P2 hardening; live compensation failure is reported as
`SessionLostRemoteUnknown`, never as an ordinary cancellation or protocol error.

Fresh ids for the rotated bundle are validated and checked for absence outside
the config lock. The repository then reloads the latest generation, repeats the
anchor comparison and rebuilds the candidate with those exact preflighted ids.
Under the same final config lock it first durably records the candidate marker
in the auth intent and then installs the normal credential intent; credential
store writes happen only afterward. A crash in the marker/journal gap sees the
exact source and revokes it. Auth intent alone never authorizes deletion of
candidate ids; only the credential journal proves ownership. Fresh ids MUST NOT
be recorded before absence preflight.

Destructive live auth transitions additionally require a non-`Clone` opaque
ownership token bound to the exact auth-intent byte digest. The broader
crate-private credential APIs still express caller-held operation locks by
their `_with_operation_lock` boundary rather than a typed lock guard. Converting
that naming-only capability into one guard type is accepted P2 hardening; it
does not permit shell access and does not weaken the auth-intent ownership token
or source/candidate recovery checks.

Connections that hold credentials MUST NOT be retargeted through a generic
metadata mutation. Canonically equivalent endpoint URLs share one trust
identity; a pinned endpoint cannot coexist with an unpinned or differently
pinned alias. Rebinding is a separate credential-aware transaction.

An authenticated-session bind is one credential-aware repository candidate,
not a sequence of shell writes. It atomically publishes the validated identity,
connection and trust metadata, optional local `storage_id`, credential bundle,
active profile and the calling client's active connection. Remote-only clients
publish no storage binding. A local session MUST create or idempotently reuse
its storage before supplying `Some(storage_id)`; `None` preserves any existing
binding and cannot clear it. `Some` may fill a missing binding or exact-match
the existing value, but cannot replace it or reuse another connection's value.
A fingerprint replacement requires an explicit compare-and-replace trust
decision. A crash may leave an unreferenced local storage, but canonical config
must never reference a missing one. SQLite storage metadata is a recoverable
projection of Config v2 and is reconciled after publication.

Profile removal, logout and refresh rejection use the same credential journal:
they first remove durable references and active selections, then delete proven
unreferenced OS credentials. A generic metadata mutation or empty credential
replacement MUST NOT stand in for revocation.

Legacy keyring values are not versioned by old clients and therefore cannot be
covered by the file digest. No consumer may activate v2 until its credential
write and refresh paths move in the same vertical slice.

The shared `session` surface is active for COSMIC and FFI; future CLI session activation MUST
migrate as a vertical slice rather than combine it with an old config or
keyring writer. Crash-recovery auth intents, password registration/login, OIDC
PKCE login, refresh/logout and cancellation are recovery-tested. Service-token
composition remains a separate future activation. Dual-writing v1 config is forbidden:
after the first v2 token rotation rollback is forward-fix only unless a separate
secret-safe reverse migration is designed.

Recovery evidence covers strict parser/root bounds, malformed/future/cross-root
intent before credential cleanup, source-only and candidate-marker crash cuts,
exact committed-candidate preservation, already-removed target acceptance,
restore blocking while stale credential backups remain, and real Tokio runtime
drop after dispatch with no second refresh/login. Password evidence additionally
covers present/absent sources, ABA/rebase, KDF coherence, canonical account/auth
binding, cancellation before candidate publication, compensation failure,
single-shot transport classification and secret redaction.

A migration MUST include fixtures for every supported input version, an
idempotence test, a cross-client round-trip test and recovery behaviour for an
interrupted write.

## Async-effect rules

Any user-replaceable operation (probe, login, OIDC, unlock, detail load, sync)
MUST have:

- a stable operation ID carried by request and completion events;
- cancellation propagated to the underlying listener/request where possible;
- a timeout represented as a typed outcome;
- reducer logic that ignores late completions for inactive operation IDs;
- tests for cancel-then-retry and A-then-B/out-of-order completion.

Dropping a UI receiver without cancelling its producer does not count as
cancellation.

## Architecture exceptions

### Policy

Architecture checks fail closed. A new exception is allowed only when all of the
following are present:

- the smallest exact path, dependency or feature scope;
- a named responsible owner;
- a linked tracking issue and an explicit expiry date;
- the reason the canonical extension point cannot yet be used;
- risk and compensating tests;
- a measurable removal condition.

An exception MUST NOT authorize plaintext credential persistence, a new crypto
implementation, loss of unknown config namespaces, or omission of compatibility
tests. Those require redesign and security review, not an allowlist entry.

Exceptions expire automatically and MUST NOT be broadened to accommodate new
uses. When the removal condition is met, the exception is removed in the same
PR. Permanent changes to ownership require this map and an ADR to be updated
instead.

### Migration exception ledger

These entries record debt that existed when ADR 0001 was accepted. They freeze
the current scope; they do not permit additional call sites or dependencies.

| ID | Owner | Frozen legacy scope | Risk | Compensating control | Removal condition |
|---|---|---|---|---|---|
| MIG-005 | `@constXife` | COSMIC default-root resolver in `apps/cosmic/src/backend/mod.rs` (`ZANN_DB_URL`, home-directory lookup and current-directory fallback) | implicit root selection | explicit-path and active-database binding tests; no new root derivation below the composition boundary | an explicit client root replaces the legacy shell-local default-root fallback (ADR phase 2) |
| MIG-006 | `@constXife` | remaining `apps/cosmic/src/screens/vault.rs` and its screen submodules; Connect and unlock routing/admission/focus/idle policy are extracted and excluded | divergent UI behaviour and stale async results | native vault operation-ID tests; shared Connect/unlock policy tests, FFI conformance, scoped recovery and native cancellation tests prevent reintroducing extracted policy | remaining native flows consume `zann-flows` and `zann-ui-core`; shell-local flow policy is deleted (ADR phase 6); [#258](https://github.com/constXife/zann/issues/258), expires 2027-02-15 |
| MIG-009 | `@constXife` | `zann-db` local vault key binding (`bind_cache_key_fingerprints_in`, the leased claim) the catalog slug check in `zann-client-sqlite::reconcile_catalog_rows`, and `SyncCursorRepo::adopt_legacy_last_seq` from the checkpoint load: a pre-`0002` remote vault with the internal `local::<id>` slug and no bound key, and its cursor without `last_seq` | a legacy projection claimed under a key it was not encrypted with | adoption only when every cached item carries the catalog-proven key fingerprint and every pending change has its item; a cursor's sequence is recorded only while `last_seq` is NULL and the cursor is unchanged; `crates/zann-db/tests/local_legacy_projection.rs` | no database predating migration `0002` remains (every legacy device has synced once); expires 2027-02-13 |

The entries that still predate the exception policy have `@constXife` as owner;
their ADR removal phase temporarily replaces calendar expiry and the accepted
ADR serves as their tracking reference.
MIG-006 now has issue #258 and a calendar expiry because phase 6 has started;
its previous review date is retained as the expiry without extending the debt.
On 2026-11-17 the owner explicitly extended MIG-006 expiry and MIG-005 review to
2027-02-15: passkey account access (#30) took precedence over phase 6, and that
change narrowed MIG-006 by extracting the recovery wizard into `zann-flows`.
Neither scope grows; the next extension again requires an explicit owner decision.
Every remaining grandfathered entry still has a fail-closed `review_on` date; review may
narrow or remove its scope, but cannot silently extend it. Each entry MUST gain
an issue and calendar expiry when work on its phase starts. Any scope increase
requires a normal, issue-linked, time-bounded exception immediately.

## Definition of Done

A new or changed shared capability is done only when:

### Ownership and API

- its canonical owner and consumers match this map;
- business rules are represented by typed inputs, outputs and error kinds;
- platform variation is behind a documented port or declarative data contract;
- no consumer reconstructs policy from strings, JSON shapes or database rows.

### State and security

- secrets cross a boundary only when explicitly requested and are never logged;
- persisted/wire formats are versioned and have backward-compatibility tests;
- config writes are atomic, locked and preserve other namespaces;
- crypto changes use the `zann-crypto` API and pass golden/property tests;
- cancellation, timeout and stale-response behaviour is defined for async work.

### Consumers and tests

- owner unit/contract tests cover success and failure paths;
- every thin, non-default client feature compiles and tests in isolation, and
  its resolved normal-dependency closure is checked against its contract;
- each affected CLI, COSMIC and Apple/FFI adapter builds and passes conformance
  tests;
- DB-backed tests cover final sync/auth state when persistence semantics change;
- fixtures cover migrations and serialization when a durable contract changes.

### Cleanup and enforcement

- every affected consumer uses the canonical implementation;
- replaced code, dependencies and compatibility shims are deleted;
- the dependency/source guard is updated to enforce the resulting boundary;
- no exception is added merely to make CI green;
- the associated migration exception is removed or narrowed;
- architecture docs and migration/release notes are updated when the public
  contract or owner changes.

A migration that adds the shared implementation but leaves independently
callable legacy policy is not complete.

### Tauri retirement (#249)

`apps/desktop` and its build/test/WebDriver jobs are removed. MIG-001, MIG-003
and MIG-004 are retired with their implementations. MIG-005 retains its
grandfathered review date; MIG-006 uses issue-linked calendar expiry. The
remaining exceptions retain only the COSMIC debt listed above. MIG-009 is unrelated and remains unchanged.
Native applications use the canonical server backup importer (#243) and shared
password/passphrase generator. Product icons live in `assets/icons`, outside
client shells. The `desktop` Config v2 namespace, native preference files and
crypto/config migration fixtures remain canonical shared state.

### Completed local-vault and persistence migrations

MIG-002, MIG-007 and MIG-008 are complete. `zann-core` contains pure domain fields;
SQLx row decoding and JSON column envelopes are owned by `zann-db`. The local
vault port is `zann-client::app::local::LocalVaultService`; its SQLite/native
implementation is `zann-client-sqlite::local_vault`. The optional `local-vault`
feature composes keystore unlocking and backup/snapshot/verify implementations.
`LocalVault::open` requires an explicit `LocalVaultPorts` bundle: `Keystore`,
`HardwareAuthenticator`, `CredentialStore` and the read-only
`LegacyCredentialSource`. `LocalVaultPorts::system_default` composes the desktop
backends once for the URI and file-location factories;
`LocalVaultPorts::with_platform_secrets` takes a shell's own `Keystore` and
`SecretStore` and keeps credential account naming in `OsCredentialStore`.
Unlock and session operations never select backends. `open_vault_at_path`
takes an absolute native path, creates its parent owner-only and canonicalizes
it once, so platform symlinks above an app container (`/var` →
`/private/var`) never reach the symlink-free SQLite location checks.
`zann-keystore/remembered` and `fido` are platform-neutral; `secret-store` and
`ctap-hid` select the OS implementations. `test-support` exposes a deterministic
fake and is never selected by production composition. Enrollment creates a
non-serializable pending credential (Touch 1), then derives and verifies its
DWK before wrapping the master key (Touch 2). The local service and FFI expose
an inter-touch progress callback. `LocalError::Unlock` preserves `{ kind,
message }` and its source; FFI projects the two fields without parsing text.
The default sync adapter remains free of keystore, keyring and FIDO dependencies,
with a dependency-closure contract guarding that boundary. COSMIC has no direct
FFI or database dependency; UniFFI converts records and forwards the same port.
Its one constructor, `create_core(db_path, keystore, secret_store)`, takes the
native path and the `PlatformKeystore` / `PlatformSecretStore` foreign
callback interfaces that Swift and Kotlin shells implement over Keychain
(`SecAccessControl`) and Android Keystore; adapters wrap received secrets in
zeroizing values at once.
The superseded `zann-app` package is deleted.

Standalone local-only storage creation is removed (#241). Server authentication
is the sole production source of per-account Config v2 KDF identities. The
local port owns device-unlock initialization and edits only server replicas. First sync selects its catalog without a
shell follow-up selection heuristic. Disconnected replicas retain offline
editing, pending history, export, snapshots and verify. SQLite migration 0004
rejects nonempty legacy local-only data instead of deleting or remapping it.
The opt-in `zann-client-sqlite/test-support` fixture seeds an explicit synthetic
remote replica and identity without network I/O; `zann-ffi/test-support` projects
it for Apple tests. Debug Apple bindings enable it, release bindings do not.
No new MIG exception or compatibility writer is introduced. MIG-003 and MIG-006
no longer include standalone local creation, selection or welcome-choice policy.

The CLI uses `ConfigRepository`, `CredentialStore` and `zann-client::server`.
Its in-memory context view is projected from Config v2 and is never serialized.
Remote item operations use the shared redirect-free transport and bounded
responses; service-account authentication uses the canonical auth transport.
The server observation must verify its signature and receive explicit trust
before configured credentials are read. `--insecure` permits loopback HTTP and
does not disable certificate verification. The CLI and `zann-client-sqlite`
no longer write `config.json`. The Tauri writers are deleted; MIG-005 now
covers only COSMIC's remaining default-root resolver.


### Server backup restoration (#243)

`zann-core::ItemMetadata` owns item tags/favorite. The canonical sync models,
wire adapters and SQLite item/pending CAS proofs carry the same attributes.
`zann-client::app::BackupImportSession` binds an explicitly selected storage,
master key and cancellable deadline; it exposes catalog preparation and sync
without bearer access. `zann-client-sqlite::maintenance::backup` owns streaming
file validation and transactional item/history/pending publication. Tauri's
plain remote importer and its direct routes have been removed.

Personal source vaults map only to the selected account's personal vault.
Shared vaults match by source identity or deterministic `import-<source UUID>`
slug, never by nonunique display names. Missing shared vaults are created via
the canonical pinned transport; only sync materializes the catalog locally.
Repeated item paths are reported as skipped, deleted backup records are skipped,
and successful import drains all pending batches before returning.

Migration 0005 leaves previously uncaptured item attributes explicitly unknown
(SQL NULL). Offline payload reading remains available; sync cannot publish an
unknown pending attribute set and export cannot invent empty attributes.
Clean projections can use the existing explicit sync reset followed by full
sync. Reset refuses pending, dirty or non-server history state; preserve such
roots and use the cutover instructions in `docs/migrations/item-metadata.md`.
The test-only `zann-integration-tests` package exercises real HTTP, Postgres
and SQLite together, without adding client dependencies to the server crate.
