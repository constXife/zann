---
title: Audit-surface status
description: Security-sensitive modules, ownership, and audit readiness.
---

The audit surface is the small set of security-sensitive modules that receive
security labeling, explicit ownership and stricter CI checks. The list is
source-based: moving policy behind a new adapter does not remove it from the
surface.

## Current status

No release is designated as fully audited or “blessed” yet. Until that changes,
the automated gates provide regression protection but are not a substitute for
a focused security review.

The current surface covers:

- YAML decoding and error redaction in `crates/zann-yaml/**`. The shared parser
  accepts one document, rejects duplicate keys and YAML merge keys, and reports
  only an error category and available source coordinates. Schema validation
  stays with server settings, policies and delivery.
- Apple path/credential-port composition and blocking-FFI execution in `apps/apple/Zann/Composition/**`,
  desktop service activation in `apps/apple/Zann/Platform/macOS/MacComposition.swift`,
  and native secret adapters in `apps/apple/Zann/Keychain*.swift`;
- Apple auth/unlock invalidation in `apps/apple/Zann/{AppModel.swift,Connect/**}`,
  owned clipboard delivery in `apps/apple/Zann/Platform/Clipboard*.swift`,
  and mobile system web-session/privacy lifecycle in `apps/apple/Mobile/**`;
- native backup staging, picker ownership, cleanup and lifecycle maintenance in
  `apps/apple/Zann/Maintenance/**`, and signed local mobile artifact preparation
  in `apps/apple/release-mobile.sh`;
- Apple transient reveal state in `apps/apple/Zann/Platform/FieldRevealState.swift`,
  security preference controls in `apps/apple/Zann/DevicePreferenceViews.swift`,
  and masked field editing/copying in `apps/apple/Zann/Vault/{ItemDetailView,ItemEditorView,FieldEditorRow,ItemDetailFieldRow,CopyValueButton}.swift`;
- compile-time isolation and temporary-replica activation of Apple UI-test
  ports in `apps/apple/DebugSupport/**`;
- OIDC callback transport, redirect/state/PKCE admission and provider request
  cancellation in `crates/zann-client/src/oidc{.rs,/**}` and its opaque FFI
  projection in `crates/zann-ffi/src/session/oidc.rs`;
- mobile identity/signing configuration in `apps/apple/{project.yml,Mobile.xcconfig,Mobile/**}`
  and fixture/profile selection in `apps/apple/ZannCoreKit/{build-xcframework.sh,check-build-profile.sh}`;

- website origin parsing, PSL/equivalent-domain matching, login rules and fill
  admission in `crates/zann-autofill/**`, including the vendored data and pins;
- Site icon capture in `apps/extension/src/site-icons.js` and browser IPC.
  A one-use grant binds admitted hosts to the channel and selected vault.
  Replication in `crates/zann-client/src/sync/engine/site_icons.rs`,
  `crates/zann-db/src/services/site_icon_sync.rs` and
  `crates/zann-server/src/domains/sync/http/v1/site_icons.rs` binds the
  authenticated account, vault and host to encrypted storage. The server
  enforces vault read access and keeps each account's collection private.
- Item deletion from `apps/cosmic/src/screens/vault/trash.rs` or
  `crates/zann-ffi/src/trash.rs` passes through
  `crates/zann-client-sqlite/src/local_vault/trash.rs`. Scope and confirmed row
  revisions bind single items, selected groups and vault-wide emptying.
  Moves and restores validate every target and write all changes and sync
  intents in one SQLite transaction. A stale target aborts the group.
  Sync still checks each item independently on the server. SQLite migration
  0017 enables a scrubbed pending purge. The local item repository erases the
  payload and all history within a single writer transaction. The server sync
  handler checks the exact base sequence and write access. Migration 0007
  prevents resurrection of the resulting payload-free deletion generation.
  Offline clients learn of the purge on sync. Prior exports, snapshots and
  backups remain independent copies.
- User-selected item icons. `apps/apple/Zann/Vault/ItemIconImage.swift` and
  `apps/cosmic/src/screens/editor/icons/file.rs` bound
  local input files and decoded dimensions before producing a thumbnail.
  The Apple `WebsiteIconPicker` and `WebsiteIconLookup` pass an explicitly
  confirmed site through `crates/zann-ffi/src/website_icons.rs` to
  `crates/zann-client/src/app/website_icons/`. The COSMIC editor calls that
  same service directly on Find icons. Requests start at the public
  HTTPS origin root without credentials, cookies, login paths or query strings.
  DNS addresses are checked and pinned. Redirects, manifest and images stay
  on the same origin. Download count, bytes, time and image dimensions are bounded.
  The site can observe the caller's IP. No lookup runs on display or sync.
  `crates/zann-core/src/item_icon.rs` admits fixed-size pixels from the encrypted
  item. The icon shares the item's access and history. No image container,
  file path or photo metadata enters sync. The browser icon cache stays separate.
- local IPC authorization, replay protection, Noise/signature binding,
  private identity/pairing persistence and lifecycle in `crates/zann-daemon/**`;
- the stateless framing/registration bridge in `crates/zann-native-host/**`
  and `crates/zann-client/src/native_messaging.rs`;
- the browser port and delivery lease under `zann-client/src/app/local`, its
  native adapter, and bounded login page reads in
  `crates/zann-db/src/{services/browser.rs,local/item_repo/browser.rs}`;
- reverse candidate index in `crates/zann-autofill/src/matcher/index.rs`,
  journal in `crates/zann-db/migrations/0016_browser_login_changes.sql`,
  OS notifications and writer reservation in `crates/zann-db/src/sqlite_watch.rs`
  and `sqlite_watch/windows.rs`,
  background build and matching in
  `crates/zann-client-sqlite/src/local_vault/browser/{worker,update,query,cache}.rs`
  and session invalidation in `local_vault/context.rs`. Check cancellation
  during OS and SQLite waits, release of page keys and generation checks before a
  worker can write to the index of a new selection. Review per-vault event
  isolation, cross-process notifications before commit, query races with publication, pinned file and logical
  identity checks, snapshot consistency and rebuilds across journal gaps.
  Check URL and regex lifetime, engine eviction, ciphertext and key revision
  binding, and fresh authentication before fill in `local_vault/browser.rs`.
  Only public unmasked text usernames within the IPC bound may be retained.
  Clear titles and usernames on eviction or lock. No passwords, OTP seeds,
  payloads or keys may enter the projection or survive a selection change;
- the login page bound in `zann-core/src/constants.rs` and the supporting
  `crates/zann-db/migrations/0006_browser_login_index.sql` index;

- cryptographic primitives and their compatibility fixtures in `zann-crypto`;
- core and server authentication and access-control policy;
- OS secret storage in `zann-keystore`;
- Config v2, credential lifecycle and their crash/recovery tests in
  `zann-client`;
- signed server-identity verification and its opaque trust proof in
  `zann-client`;
- the sync owner, secret-bearing payload-key models and persistence ports under
  `crates/zann-client/src/sync/**`;
- the DB-free authenticated application facade and operation-scoped sync-store
  factory port in `crates/zann-client/src/app.rs`;
- the production bidirectional SQLite sync adapter in `zann-client-sqlite`,
  including its pinned existing-file opener, exact Config v2 generation lease,
  bounded projection readers, initial personal-key publication and atomic
  storage/catalog/item/checkpoint CAS seams in `zann-db`;
- local payload decryption in `crates/zann-db/src/services/{mod,items,item_list}.rs`,
  including the selected-vault search and list projections. Date bounds in
  `crates/zann-db/src/local/item_repo/listing.rs` filter the existing modification
  timestamp before payload matching. The rules in
  `crates/zann-core/src/{item_subtitle,vault_search}.rs` select displayable
  subtitles and restrict search evidence to metadata, field labels and a note marker;
- payload-version admission in `zann-crypto/src/secrets/codec.rs`, local
  exact-source edit/history/pending transactions in
  `zann-db/src/local/item_repo/edit.rs`, and shared-server payload admission
  in `zann-server/src/domains/items/payload_admission.rs` and its item,
  secret and sync mutation callers;
- server audit-log infrastructure;
- privileged shared plaintext backup admission/publication in
  `zann-server/src/domains/backup/**`, its `cli/{export,import}.rs` adapters,
  and transaction/paged source reads in `zann-db/src/repo/{backup,vaults,devices,items}.rs`;
- native secret generation in `crates/zann-ui-core/src/generator/**` and its
  one-to-one `crates/zann-ffi/src/generator.rs` projection: bounded explicit
  policy, unbiased draws from OS entropy, fail-closed errors, dictionary
  integrity and redacted/zeroized generated values.

`CODEOWNERS`, the `t: security` labeler and the `audit-surface` CI job must be
updated in the same change whenever this list grows or moves. Client ownership
and dependency direction are additionally enforced by
`scripts/check-client-architecture.sh`.

## Release record

There are currently no blessed releases. A future entry must name the exact Git
revision, reviewed paths, review date, known limitations and the checks that
were run; a version number alone is not sufficient.

Local vault port and maintenance ownership: `crates/zann-client/src/app/local/**`,
`crates/zann-client-sqlite/src/local_vault/**`, and SQLite maintenance/row decoding
under `crates/zann-db/src/{domain_row.rs,local/maintenance.rs,local/sync_repo/**}`
are included in the sensitive review surface.

The remote-only `zann-client::server` capability and the decomposed
`zann-client/src/config/v2/**` modules retain the same sensitive review gates.

Server-replica cutover: `crates/zann-db/migrations/0004_server_replicas.sql`
and `crates/zann-db/tests/server_replicas_migration.rs` preserve legacy data
on refusal and retain server ciphertext and pending changes during upgrade.


Server backup restoration additionally covers `zann-core/src/item_metadata.rs`,
`zann-db/src/services/create_item.rs` and migration `0005_item_metadata.sql`.
Item attributes participate in the same sync CAS proof as ciphertext; legacy
unknown attributes are refused rather than synthesized. The backup import
session, file preflight and transactional publication remain under the existing
application/sync/SQLite owners.

## Shared interactive Connect policy

`crates/zann-flows/src/connect.rs` and its submodules own native Connect stage,
registration, trust sequencing, operation admission and cancellation/result policy.
`crates/zann-ffi/src/connect_flow.rs` and submodules project this reducer without
transport or runtime policy. COSMIC consumes it directly; Apple executes the same
typed effects through existing `RemoteSession` calls. Executors must capture
opaque prepared/trust/browser capabilities before dispatch, register auth
cancellation before awaiting, and check instance/operation/phase before installing
results. Late successful, failed or browser-start results must have no UI or OS
effect after Back, Cancel, replacement or terminal success.

Compensating tests: `crates/zann-flows/src/connect/tests.rs`,
`crates/zann-ffi/tests/connect_flow.rs`, COSMIC Connect/executor tests and Apple's
`ConnectFlowAdapterTests` / `ConnectFlowBindingTests`. The architecture guard
forbids runtime/transport/platform dependencies in `zann-flows` and the retired
shell Connect reducer shapes. Native executors do not abort canonical crash-safe
credential commits or roll back a completed trust decision.
## Chromium extension (#25)

- `apps/extension/**`: packaged MV3 permissions/CSP, toolbar, per-host grants, optional all-HTTPS field suggestions and
  script registrations, isolated DOM adapter, worker port/document binding and
  extension-origin field chooser; identity storage and transient capture/fill lifecycle.
- `crates/zann-browser/**`: WASM projection, browser entropy feature selection.
- `crates/zann-client/src/browser_ipc{.rs,/**}`: canonical shared wire/signature and
  single-flight client; no daemon-local protocol copy remains.
- Website linking in `apps/extension/src/website-link.js`,
  `crates/zann-daemon/src/engine/website.rs` and
  `crates/zann-client-sqlite/src/local_vault/browser_link.rs`. The paired
  toolbar can search login paths outside the current site's matches and grant
  future password fill on a new origin. Review the two explicit gestures,
  document recheck, one-use channel ticket, scope and revision checks,
  SSO veto and atomic edit. A compromised pairing could exercise this
  authority. No inline or web content entry point may initiate it.
- `crates/zann-client-sqlite/src/local_vault/browser_save.rs`: selection-bound
  typed login creation under the native lease.
- `crates/zann-db/src/services/create_item.rs`, `local/{item_repo,item_history_repo,pending_change_repo}.rs`:
  one item/history/pending transaction used by browser and native creation.
- `crates/zann-ui-core/src/generator/`: shared bounded OS-CSPRNG password generation.

Browser pages have no window-message or external-runtime entry point. Only the
packaged isolated adapter and extension iframe use internal runtime ports. The
worker verifies the granted host, top document, stable runtime document IDs,
read-only iframe ancestor origins and active tab before release. Detection in
`apps/extension/src/fields.js` may prepare an inert frame on a granted active
document. A paired login or OTP form can send the site context to the local
daemon during discovery and rank the first page with profile-local usage.
Missing pairing and generation-only forms must not launch the host.
Check `apps/extension/src/{fields,autofill,continuation}.js` for split sign-in.
A username-only action must check native revision, pairing and document
without requesting a password. Only the toolbar may copy a username on a
form-free page. Reclassify the form before dispatch and between writes.
Verify that an input handler replacing or retyping the next field stops
insertion. The worker accepts step hints from the packaged popup and its
own inline controller. Hints are bounded, scoped to tab, origin, pairing
and vault generation, and affect only transient ranking of admitted rows.
Review `apps/extension/src/prepared-logins.js` for separate staging and opening
challenges. Only the inert verified frame can receive labels and icons before
focus. A trusted primary pointer press may start the stored pairing read
and fresh iframe challenge for a staged list. No field token or native
request may originate from this hint. Cancel a press without focus and
verify the list stays inert and keyboard focus gets a new challenge.
Hold the two checks independently. Neither alone may enable the list.
After focus and admission the worker must recheck the field, document,
grant and native revision before activation.
Check that parallel reads of the bound tab, document and Chrome permission
all succeed before an inline field operation.
The passive observer must accept no further RPCs. A disconnect, lock, index
revision change or revocation must purge both staged and parked rows.
Dismissal removes action listeners and field authority. Reopening must
repeat admission and revision checks even on a warm connection. Only an
inert list may apply MRU permutations. Check that offsets cannot introduce
a new row, duplicate a row or change the item ID used for a fill. A trusted fill rechecks
the current vault record. The daemon checks pairing for each request even on reused channels.
The iframe keeps its viewport while hidden in the same document. Check
that close makes the frame inert, invisible and unable to receive pointer
events. A resize or scroll must never reveal it. Chrome's runtime port
must admit a fresh opening before the parent restores interaction. Review the
one-use port binding, per-opening challenge and listener removal in
`apps/extension/src/chooser-document.js`, cleanup on close and rejection of
stale events before showing fresh matches. Only the worker holds a native
channel across openings. Check `apps/extension/src/paired.js` for same-document
ownership, pairing revalidation and expiry at five seconds since dispatch.
Focus must share a pending handshake and recheck the stored pairing. Once a
lookup or fill claims the connection, only a prepared or published page or a
successful fill allows retention. Verify that
in-flight cancellation, errors and document invalidation close the channel,
and that a delayed disconnect cannot invalidate a replacement channel.
Large lookups expose only matched IDs and quality until the profile ranks
the directory. The daemon observes requested IDs in ranked page order.
Verify that a `login_page` request cannot read labels by ID outside the
current scope or matching site. Verify that pending pages cannot replace
an active row or publish after cancellation. The paired extension is trusted to
observe browser document identity and require an actual chooser gesture. Passwords,
TOTP values, page URLs and query results never enter extension storage. The
versioned client signing seed/server pin and bounded opaque successful-fill MRU
persist in trusted-context-only local profile storage; browser profile/key compromise remains
inside the existing approved-client threat limit.

An extension-origin iframe protects its contents from page reads and CSS; it
does not make an embedded chooser browser chrome or prevent page clickjacking.
Closed shadow embedding is layout encapsulation, not an authorization boundary.
This explicit tradeoff is recorded in ADR 0007's inline implementation contract.

One-time-code enrollment additionally covers `zann-crypto/src/ipc_pairing.rs`,
`zann-client/src/browser_ipc/pairing.rs`, `zann-daemon/src/engine/pairing.rs` and
the WASM pairing projection. Review the five-attempt native window, monotonic
expiry at start/commit, generation replacement, final Noise transcript/identity
binding, directional confirmation, one-use proof/code state and durable
publication before pin installation. No code or verifier may enter persistent
extension storage, native identity snapshots or diagnostics.

Successful-fill ordering adds the strict local schema/ranking owner at
`zann-client/src/browser_ipc/usage.rs`, its WASM projection and `apps/extension/src/usage.js`.
Review native-only `match_quality` production, stable complete-search sorting,
server/storage/vault isolation, DOM-acknowledgement before recording, no query /
release-only writes, identity-serialized update/reset and storage-failure outcome
reporting. Only opaque IDs are retained; no credentials, URLs or timestamps.


Virtual login lists add `zann-ui-core/src/login_list.rs`, the shared prepared
text query in `filter.rs`, `zann-browser/src/login_list.rs`, and the packaged
`apps/extension/src/login-list.{js,css}` adapter. Filtering sees only admitted
public labels, preserves rank and maps back to original IDs. Review bounded
window projection, transient query lifetime, keyboard/IME guards, revision checks
on detached rows and shared DOM rendering; no filter may grant native access.
The WASM dependency on toolkit-neutral presentation must retain the existing
no-DB/no-HTTP/no-keystore feature boundary.

## Native unlock and scoped recovery (#270)

Review `zann-core::unlock`, `zann-ui-core::password`, `zann-flows::unlock`,
`zann-client::app::{unlock,connection_removal,local::recovery}`,
`zann-client-sqlite::local_vault::recovery`, `zann-db::{sqlite_pin,local::recovery}`
and the thin FFI/Apple/COSMIC adapters together. Password feedback exposes only
translation keys, never estimator patterns or typed secret values. Existing
credentials are passed unchanged; new-password rules share one owner.

A recovery confirmation is scoped to one exact preview token, local generation,
data version and keyring value. Snapshot failure, cancellation, stale data or an
unconfirmed unsent-data warning must preserve local records. SQLite writer
reservation and source validation precede Config account-profile removal/remembered
unlock disarm; local deletion and instance UUID rotation commit atomically.
Ordinary pool TEMP triggers reject writes from stale database instances, even on
reconnected pool connections. Recovery is native-only and sends nothing remotely.
Account removal uses the existing credential journal, never a second credential
store. Device reset retains server sign-ins; neither operation claims to recover
forgotten encryption passwords.

Verify cross-account key isolation, encrypted snapshot restoration, stale preview
rejection (including same-cardinality edits), snapshot failure, post-reset stale
handles, and late unlock result rejection. Shared idle/focus policy applies while
account/recovery screens hold an unlocked root. Trusted OS authentication sheets
must not cancel their own unlock, and startup remembered-unlock must not repeat
on every lock.

## Account-scoped replicas (ADR 0011)

Review `zann-client::config::v2::{replica,profile,anchor,generation_model}`,
`repository::{connections,credential_remove,auth_intent}`, `app::connections`,
`zann-client-sqlite::{target_binding,local_vault::recovery}` and SQLite migration
0007 together. Endpoint trust has one normalized owner; replica storage and key
fingerprints belong to exact profiles. Pending `expected_account_subject` is only
a reconnect constraint. Authenticated `/me`, exact-source credential journals and
Config generation leases must precede selected-UUID cache claim release. Adding,
logging out or removing another profile must not redirect keys, data, tokens or
in-flight operations. Check old primary/backup/journal refusal before database
migrations and credential I/O, and shared Add/Reconnect effects through native/FFI
consumers. No personal plaintext or account key crosses the server boundary.

ADR 0012 adds authenticated `AccountKeyOrigin` to the existing account-envelope
AAD, shared-only enrollment and sync admission. Review
`crates/zann-client/src/app/account_keys/enrollment.rs`,
`crates/zann-client/src/session/account_identity.rs` and
`crates/zann-client/src/sync/engine/catalog.rs` with the existing keyring CAS and
sync proof boundary. A random candidate is persisted before its Config fingerprint;
local-cache purpose cannot publish personal keys. The explicit format/policy-change
procedure is in `docs/operations/shared-cache-key-cutover.md`.

## Headless passkeys (#200)

`crates/zann-passkey/**`, `zann-crypto::es256` behind the `passkey` feature,
`zann-autofill::RpId`, and `zann-core::item_policy` own credential custody,
ES256/COSE/attestation, origin admission and personal-only eligibility.
Review immutable `get_assertion`, permanent zero counters and BE/BS flags,
explicit presence and truthful verification, bounded candidate/ID/key input,
PKCS#8 validation and zeroizing temporary key material. Provider adapters must
authenticate observed origins and bind fresh confirmation to one operation;
this headless stage does not qualify a live browser/OS provider.

`zann-ui-core::{item_policy,item_detail,item_editor,categories}` and shared
schemas project only public profile-admitted passkey fields. Neither malicious
payload field kinds nor reveal/copy metadata can expose a passkey key through
the generic detail/editor APIs. FFI and COSMIC consume the same policy. Local
write encryption and server typed/history payload admission reject shared
passkeys. Vault `v1` envelopes, sync checkpoints and keyring transitions are
unchanged. Regression coverage includes standard RFC/W3C/CTAP vectors and two
independent offline credential copies. Live browser/OS provider qualification
remains #293–#294.

## Passkey portability (#292)

Review `zann-passkey::exchange`, `zann-client::{passkey_exchange,private_output}`,
`zann-client-sqlite::local_vault::passkey`, canonical backup/verify validation,
and `zann-db::services::{item_batch,create_item}` together. The same pure codecs
serve native shells, FFI and the file-only offline CLI converter. Native CXF
exports require the #297 permit; conversion operates on an explicitly chosen
already-plaintext file and never opens an unlocked vault or server session.

Imports require explicit personal/client-encrypted targets, validate the complete
bounded document before writes and publish item/history/pending rows in one
SQLite transaction. Duplicate RP/credential identities cannot replace a different
public key or user handle. Cancellation or generation changes roll back prepared
writes; after commit starts, await its outcome. No public item identifier is
derived from a credential ID. The active-type index keeps scans bounded.

Canonical `v1` passkey payloads may omit an unknown creation time and may carry
one protected `exchange_metadata` field for associated login, URL and note data;
that field is never copied/revealed by generic UI policy. The CXF namespaced
extension preserves RP display names and exact/unknown creation times. No item
ciphertext/KDF/AAD format changes. KeePass history, encrypted XML, nonzero counters,
unsupported algorithms/extensions, ambiguous/duplicate fields and invalid points
are refused. Source errors retain structured parser location/category while
Display/Debug and the exposed source chain omit secret values.

The synthetic RFC-key corpus covers all codecs, immutable valid assertions,
plain/encrypted server restores and independent pulls, `VACUUM INTO` snapshot
restoration, unlocked semantic verification, step-up replay, private publication,
shared-target rejection, cancellation and all-or-nothing import.

### Plaintext export step-up (#297)

`zann-client::app::local::export`, `zann-client-sqlite::local_vault::{export,export_file}`,
`maintenance::private_output` and `zann-ffi::export` own the proof-to-publication
boundary. A fresh local factor mints one opaque 120-second permit tied to the
current root, keyring, context generation, policy and cancellable operation.
The default policy accepts the device password, an enrolled hardware key with
presence/PIN, or an available enrolled biometric key with a fresh OS prompt.
Strict policy requires password plus hardware/biometrics and explicitly refuses
last-factor removal. Missing or malformed policy metadata fails closed.

Review proof replay/expiry, cancellation during prompts and SQLite waits, lock
and key eviction, strict factor removal, redacted PIN/password errors, and atomic
0600 publication with failed-output cleanup. Shells show the plaintext warning
and local challenge before any export file or destination picker is opened.

### Portable encrypted archives (#298, ADR 0017)

`zann-crypto/src/backup{.rs,/**}` owns archive v1, independently of Item v1.
Audit the complete recipient context/header AAD, header authentication,
Decrypt-Before-Commit wraps, domain-separated keys, index/length/final-frame
binding and required EOF. Header size, recipient count, KDF parameters and
frame allocation are bounded before use. Recipient descriptors and key-bearing
types deliberately omit Debug; errors expose stable kinds and preserve causes.

`zann-client-sqlite::local_vault::encrypted_backup` owns preparation, native
factor I/O, handle cancellation/expiry, export and restore. Biometric-only plans
are refused before output creation. Cancellation and expiration asynchronously
retire pending slot keys even if a late handle never reaches its shell. Existing
session-bound private output publication serves both plaintext and ciphertext.
`maintenance::backup::BackupInput` reopens authenticated readers for canonical
preflight/import; no decrypted temporary file or whole-vault buffer is created.
The existing canonical decoded-input limit remains 50 MiB.

`zann-keystore::BiometricKeyStore`, `zann-ffi::platform` and Apple
`KeychainKeystore` use dedicated backup-recipient IDs and `.biometryCurrentSet`
items; remembered-unlock DWK is never reused or changed by archive creation.
A new biometric key is read back and compared before publishing its metadata;
failed pre-commit verification cleans its uncommitted entry. A dispatched SQLite
CAS is awaited outside the session gate; an ambiguous or competing metadata
commit retains the private OS key to avoid a dangling durable reference.
Existing archive slots route
only to their exact key IDs. Hardware recipient enrollment and derivation use
explicit presence/PIN/built-in-UV admission, fresh credential salts and a separate
backup wrapping-key context. Physical token/biometric behavior needs device
qualification in addition to deterministic fake-port and CI tests.

## Account epoch and recovery foundation (#30)

The shared `zann-core/src/recovery.rs` states/limits and `models/structs.rs` epoch
fields, `zann-crypto/src/recovery.rs` secrets, `zann-db/src/repo/{sessions.rs,sessions/**,users.rs,recovery/**}`
and `zann-server/migrations/0004_account_recovery.sql` are sensitive. Server
`domains::auth/{service.rs,service/**,helpers.rs}` owns the consolidated interactive
issuer; the existing core middleware owns admission. Client
`config/v2/recovery/**` shares the existing Config/CredentialStore boundary.

The [phase-1 foundation](architecture/recovery-foundation.md) is extended by the
consuming flow below: complete authorization, factor/grant revocation,
same-transaction mutation guards and replacement completion precede HTTP exposure.
Forward-migration, concurrency, recovery receipt/capacity/expiry, auth endpoint
and client restart/pin/root/read-back tests cover this slice. CODEOWNERS, security
labeling and audit CI include the new/moved paths; no crypto format is changed.

## Account passkey vertical flow (#30)

Review `zann-core/src/api/account_access/**`, `zann-crypto/src/{account_access/**,signatures.rs}`,
`zann-db/src/repo/account_access/**`, server migration `0005_account_passkeys.sql`,
SQLite migration `0011_account_passkey_auth.sql` (atomic storage metadata rebuild),
`zann-server/src/domains/auth/account_access/**`, `config/passkey.rs`, `cli/admin.rs`,
and the same-transaction interactive mutation guards across item/vault/sync/user/group/device writes.
The native owner is `zann-client::app::account_access`, its closed public request
journal in `config/v2/account_requests/**`, and the shared journaled session completion.
`zann-client-sqlite::local_vault::{account_access,recovery_codes}` publishes only
verified account keys under an independently open DeviceUnlock root.

The browser boundary adds native-only daemon admission, the account IPC projection,
WASM zeroizing PRF ingestion and `apps/extension/src/account-*`. The private page
is not web accessible and is admitted only by its exact window/tab/document.
Noise-channel completion, selected-pairing revocation/cancel, UV/PRF, negative
framing and public-response replay tests cover this boundary. Real YubiKey PIN/touch
and platform/provider qualification remain physical acceptance evidence.
