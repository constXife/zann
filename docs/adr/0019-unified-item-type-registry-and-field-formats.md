# ADR 0019: Unified item-type registry (`schemas/item_types.json`) and semantic field formats

- **Status:** Accepted
- **Date:** 2026-12-12
- **Scope:** `schemas/`, `crates/zann-core`, `crates/zann-ui-core`, `crates/zann-ffi`,
  `crates/zann-server`, `crates/zann-cli`, `apps/cosmic`, `apps/apple`, `i18n/`
- **Related:** [ADR 0001](0001-shared-client-core.md) (Accepted),
  [ADR 0006](0006-passkey-provider.md) (Proposed),
  [ADR 0009](0009-crypto-format-lifecycle.md) (Accepted)

This ADR consolidates item-type field templates, security profiles, display ordering,
and list-subtitle rules into a single canonical JSON registry, and defines a separate
second phase for semantic field formats (`FieldFormat`) without changing the encrypted
wire payload format.

## Context

Measured in `main` at `a9e7fc1` on 2026-12-12:

- Item-type definitions are split across four disconnected places that have already
  drifted:
  1. [`schemas/item_fields.json`](../../schemas/item_fields.json) — `main`/`advanced`
     creation templates, field kinds, and i18n labels;
  2. [`schemas/security_profiles.yaml`](../../schemas/security_profiles.yaml) —
     `masked_by_default`, `copyable`, `revealable`, `never_log_fields`, and
     `exposable_public_attrs`;
  3. [`crates/zann-core/src/item_subtitle.rs`](../../crates/zann-core/src/item_subtitle.rs)
     — hardcoded `SUBTITLE_KEYS`;
  4. [`crates/zann-ui-core/src/item_detail.rs`](../../crates/zann-ui-core/src/item_detail.rs)
     — hardcoded global `FIELD_ORDER`.
- Security profiles are mostly unenforced in presentation: `is_masked_by_default` has
  zero callers, and `masked_by_default`, `copyable`, `revealable`, and
  `never_log_fields` have no consumers outside tests and
  `GET /v1/system/security-profiles`. Only `exposable_public_attrs` is actively
  enforced (passkey field visibility in `item_policy.rs` and subtitle tests in
  `item_subtitle.rs`).
- Key and label drift already causes visible bugs, especially on payment cards
  (`type_id = "card"`):
  - `card.pin` exists only in `security_profiles.yaml`; `identity` lists
    `first_name`/`last_name`/`address` in the profile vs `full_name` in
    `item_fields.json`; `api` lists `name`/`headers` only in the profile;
    `passkey.exchange_metadata` exists only in the profile.
  - `FIELD_ORDER` ranks `notes` at 8 and all unknown keys at 9 (alphabetical), so card
    details show `notes` first, followed by `cardholder`, `cvv`, `expiry`, `number`.
  - `project_payload_fields` sets `label_key` to the raw field key (except OTP), so
    `number` renders as humanized `"Number"` instead of `fields.card_number`, and
    `cloud_iam.role` renders as `"Role"` instead of `fields.role_scope`.
  - `apps/cosmic/src/screens/editor/fields.rs` and
    `apps/apple/Zann/Vault/FieldEditorRow.swift` attach the password generator button
    to every `FieldKind::Password` field, including card `number` and `cvv`.
- `crates/zann-core/Cargo.toml` depends on the archived `serde_yaml` 0.9 crate solely
  to parse `schemas/security_profiles.yaml`, pulling it into all portable core and
  mobile FFI builds.
- `EncryptedPayload` ([`crates/zann-crypto/src/secrets.rs`](../../crates/zann-crypto/src/secrets.rs))
  already stores flexible `fields: HashMap<String, FieldValue>` with `FieldKind`
  (`text`, `password`, `url`, `otp`, `note`), `FieldMeta`, and `extra`, with
  `ZeroizeOnDrop` and round-trip preservation of unknown fields.

## Proposed decision

Execute in two independent phases so registry consolidation and new semantic UX
features do not mix in one diff.

### Phase 1: Unified `schemas/item_types.json` registry (consolidation cutover)

1. **Single canonical registry file:** replace `schemas/item_fields.json`,
   `schemas/security_profiles.yaml`, hardcoded `SUBTITLE_KEYS`, and global
   `FIELD_ORDER` with a single embedded [`schemas/item_types.json`](../../schemas/item_types.json)
   owned by `zann-core` (`ItemTypeRegistry`). Remove `serde_yaml` from `zann-core`.
   *(An optional generated JSON Schema via `schemars` can validate the file in IDE/CI.)*
2. **Derive security profiles from the same registry:** `SecurityProfileRegistry` (and
   `GET /v1/system/security-profiles`) is derived from `ItemTypeRegistry`. Default
   flags (`masked_by_default`, `copyable`, `revealable`, `never_log_fields`) are
   derived from field `kind`; `item_types.json` stores only explicit per-field
   overrides/exceptions (e.g., `passkey` non-revealable/non-copyable secrets, or
   non-template ceremony fields such as `exchange_metadata`). Do not carry dead
   per-field flags that have no runtime consumer.
3. **Payload-vs-schema precedence rule:**
   - Masking in `zann-ui-core`: `masked = meta.masked ?? (schema.masked || kind ∈ {password, otp})`.
     The registry may only strengthen default protection; explicit `FieldMeta.masked`
     and unknown/custom fields retain their current behavior.
   - Subtitles in `zann-core::item_subtitle`: a field qualifies only if it is both
     declared `exposable` in the registry **and** passes the existing non-secret
     `FieldKind` + `!meta.masked` check.
   - Display and edit ordering: ordered by the item type's field list in the registry,
     with unknown/custom fields sorted alphabetically after schema fields.
   - Detail labels: resolved from the field's declared `label` in the registry,
     falling back to `field_label(key)` for custom/unknown fields (fixes
     `fields.card_number` and `fields.role_scope`).
4. **Preserve current `notes` masking behavior during cutover:** `security_profiles.yaml`
   previously listed `notes` in `masked_by_default`, while the UI never masked `notes`.
   Phase 1 preserves the current unmasked behavior for `notes` so the cutover does not
   silently flip UX; masking `notes` (e.g., on `card`) is a separate explicit decision.
5. **Keep `FieldKind::Password` unchanged on the wire:** `kind` is serialized inside
   every encrypted payload, history entry, and backup. Changing `"password"` on the
   wire would force re-encryption and golden-fixture churn (ADR 0009) solely to remove
   a one-line `"secret" -> "password"` mapping. *(Optional Rust-only rename
   `FieldKind::Secret` with `#[serde(rename = "password")]` is deferred as a separate
   mechanical cleanup if desired.)*
6. **Reconcile drifted keys & `card` fields (FIDO CXF-compatible):**
   - `card` `main`: `cardholder`, `number`, `expiry`, `cvv`;
   - `card` `advanced`: `pin`, `bank`, `notes` (aligns 1-to-1 with FIDO Alliance
     Credential Exchange Format `credit-card` fields for future import/export);
   - `card` `subtitle`: `[bank, cardholder]` (strictly non-secret; `•••• 4242` /
     `last4` is deferred as a separate T2 change with an extensible subtitle spec);
   - reconcile drifted keys on `identity`, `api`, and `passkey`.
7. **CI invariants (`schema_coverage.rs`):** verify that every type in
   `item_types.json` sits in exactly one category of `ui_categories.json`, every
   declared field `label` exists in `i18n/en.json` and `i18n/ru.json`, and every
   `subtitle` key is marked `exposable`.

### Phase 2: Semantic `FieldFormat` layer and card UX (separate change)

1. **Add optional `format` to field definitions** (`password`, `token`, `card_number`,
   `card_network`, `card_expiry`, `card_cvv`, `card_pin`, `email`, `phone`, `url`,
   `totp`, `multiline`)
   and implement `zann-ui-core::field_format` (projected via `zann-ffi` to Apple):
   - **Generator eligibility:** `can_generate` derived from `format` (removes the
     password generator button from `card.number`, `card.cvv`, `card.pin`).
   - **No duplicate secret copies:** store canonical value (e.g. digits-only card
     number or normalized `YYYY-MM` / `MM/YY` expiry) and format on display rather than
     holding both `display_value` and `copy_value` copies of a secret in memory.
   - **Pure soft validation (warnings, never hard-blocking save):** Luhn check for
     `card_number`, `MM/YY` / expiration check taking `now` as an explicit argument,
     digit-length check for `card_cvv` / `card_pin`.
   - **Card network as the owner's choice:** `card.network` is a plain `card_network`
     field in the encrypted payload (`visa`, `mastercard` or empty), never plaintext
     item metadata, so the server stays blind to it in personal vaults. A new card
     number refills it only while it still holds the network the old number
     suggested (`ItemDraft::set_field_value`); lists read it as
     `zann_core::item_card_network` and never derive it from the secret number.
   - **Input hints & editor polish:** numeric keyboard hints for iOS, one-click
     `advanced` field addition in COSMIC and Apple editors, and localized schema labels
     for standard fields in COSMIC.

## System alignment review

- **Reuse:** `EncryptedPayload` (`FieldKind`, `FieldMeta`, `extra`), `SecurityProfile`
  HTTP wire DTO (`/v1/system/security-profiles`), `zann-ui-core::project_payload_fields`,
  `zann-ui-core::item_editor::ItemDraft`, and `schemas/ui_categories.json`.
- **Justified divergence:** `schemas/ui_categories.json` stays separate from
  `schemas/item_types.json` because sidebar navigation groups multiple item types into
  one view (e.g. `infra`) and owns scope/view rules orthogonal to per-type field
  schemas.
- **Realign now (Phase 1):** `zann-core` (`security_profile.rs`, `item_subtitle.rs`),
  `zann-ui-core` (`item_editor.rs`, `item_detail.rs`, `item_policy.rs`,
  `schema_coverage.rs`), `zann-server` (`infra/security_profiles.rs`), and `zann-cli`
  (`security_profiles.rs`) all switch to `ItemTypeRegistry` in one cutover.
- **Realign deferred:** `FieldFormat` semantic behavior and editor UI polish (Phase 2);
  changing `notes` default masking (separate explicit commit); `card` `last4` subtitle
  (separate T2 audit-surface change).
- **Aligned as-is:** ADR 0009 crypto envelope and `tests/fixtures/crypto/` (zero wire
  byte changes); ADR 0006 passkey `ceremony_managed` visibility and non-editable
  restrictions.

## Values interrogation

Evaluated per lever against the invariants in [`AGENTS.md`](../../AGENTS.md)
(Trust & custody, SSoT & consolidation, Crash safety & bounds, Cost & verification):

| Lever | Trust and custody | SSoT and consolidation | Crash safety and bounds | Cost and verification |
|---|---|---|---|---|
| Unified `schemas/item_types.json` + `ItemTypeRegistry` | `+` Preserves passkey strict visibility and strengthens masking precedence (`schema.masked` cannot weaken `kind`/`meta`); removes unmaintained `serde_yaml` from `zann-core` | `+` Replaces 4 drifted definitions with 1 owner; `/v1/system/security-profiles` derived from it | `+` Static `OnceLock` parse of bounded embedded JSON; zero runtime I/O | `mixed` Single file for 13 types is trivial today, but concurrent PRs editing the same type can merge-conflict (debt row below) |
| Keep `FieldKind::Password` on wire | `+` Zero re-encryption or backup/history invalidation risk | `mixed` Keeps a small `"secret" -> "password"` mapping at schema load (debt row below) | `+` Preserves exact `v1` payload compatibility and golden fixtures (ADR 0009) | `+` Zero migration cost; verified by existing `zann-crypto` golden tests |
| Strict `card` subtitle (`[bank, cardholder]`) | `+` Preserves the invariant that `item_subtitle` never reads secret fields | `+` Reuses `exposable` + `item_subtitle` check without special-casing `card` | `+` Bounded `ITEM_SUBTITLE_MAX_CHARS` single-line output | `+` Unit-tested in `item_subtitle.rs` and `schema_coverage.rs` |
| Phase 2 `FieldFormat` (canonical storage, pure validators) | `+` Formats on display without duplicating secrets in memory; removes generator from card secrets | `+` Single Rust module in `zann-ui-core` projected via `zann-ffi` to Apple | `+` Pure, deterministic functions (`now` passed in); soft warnings never block save | `mixed` ~400–600 LOC across `zann-ui-core`, `zann-ffi`, COSMIC, and Apple — deferred to Phase 2 so Phase 1 stays small |

### Deferred debt

- **Single `schemas/item_types.json` file (N-agent commutativity):** acceptable at 13
  types because edits only collide when two branches modify the same type.
  *Values-true alternative:* `schemas/item_types/<type_id>.json` with build-time
  discovery. *Trigger:* if type count or concurrent schema PR collisions grow.
- **`FieldKind::Password` naming:** wire name stays `"password"` for `v1` stability.
  *Values-true alternative:* rename Rust enum variant to `FieldKind::Secret` with
  `#[serde(rename = "password")]`. *Deferred:* optional mechanical cleanup PR.
- **`card` `last4` subtitle:** `bank` + `cardholder` does not disambiguate multiple
  cards from the same bank for the same cardholder. *Values-true alternative:*
  structured subtitle spec (`{ key, format: "last4" }`) audited under T2.
  *Deferred:* separate T2 change after Phase 1/2.
- **`notes` default masking:** kept unmasked in Phase 1 to avoid silent UX regression.
  *Deferred:* separate explicit commit deciding per-type `notes` masking policy.

## Consequences and rejected alternatives

- **Positive:** eliminates schema/profile/subtitle/order drift; fixes card field order
  and `card_number`/`role_scope` labels across all clients; removes `serde_yaml` from
  `zann-core` and mobile FFI binaries; aligns card fields with FIDO CXF.
- **Negative / costs:** one-time cutover across `zann-core`, `zann-ui-core`,
  `zann-server`, and `zann-cli` tests; Phase 2 (`FieldFormat`) adds ~400–600 LOC of
  presentation and FFI plumbing in a follow-up PR.
- **Rejected alternatives:**
  - *Raw JSON Schema (Draft 2020-12) as the primary item-type language:* poorly
    expresses UI sections, masking, subtitle priority, and ceremony rules; forces
    heavy `x-zann-*` extensions over a wire format that is always `{ kind, value, meta }`.
  - *Bitwarden/Proton-style rigid per-type payload structs:* breaks forward
    compatibility and custom-field flexibility that `EncryptedPayload` already provides.
  - *Renaming `FieldKind::Password` on the wire now:* unnecessary breaking change for
    local vaults, history, backups, and golden fixtures for negligible benefit.
  - *Keeping `security_profiles.yaml` in YAML alongside `item_fields.json`:* preserves
    dual-file drift and keeps the archived `serde_yaml` dependency in `zann-core`.
