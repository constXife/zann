# Settings: Backups & Data — Unified UX Contract

Normative specification for the **Backups & Data** settings section across all Zann clients (COSMIC, Apple SwiftUI for macOS/iOS/iPadOS, and future native shells).

Implements Section F (*Destructive Actions and Recovery*) of [Unified Experience Spec](Unified-Experience-Spec.md) and refines Settings / Import entries in [Native Client Window Map](Client-Window-Map.md).

---

## 1. Goals & Principles

- **Safe default first:** Encrypted portable backups MUST be the visually primary and first action on the page.
- **Calm clarity over fear:** Plaintext export warnings MUST clearly explain the risk and recommend encrypted backups without FUD or alarmist copy.
- **Zero unnecessary friction:** No manual "Load …" buttons, no empty dropdowns for single-choice lists, and no redundant intermediate steps when the system picker can open immediately.
- **Single active inline flow:** All multi-step flows expand inline inside their owning card, and at most **one** inline flow may be active at a time. Opening a new flow MUST cancel the previous one and zeroize any secret drafts (passphrases, passwords, PINs).
- **Consistent native grouping:** Every client MUST render the four groups as native grouped settings sections (`widget::settings::section()` in COSMIC, `Form { Section { ... } }.formStyle(.grouped)` in SwiftUI).

---

## 2. Navigation & Section Order

All clients MUST expose a single top-level Settings tab/section named **`Backups & Data`** (localized). Do not split Backups and Import/Export into separate top-level tabs.

Sections MUST appear in this exact order (safest and most common first, rare/sensitive lower):

1. **Encrypted Backup** *(recommended)*
2. **Import**
3. **Unencrypted Export**
4. **Device Recovery**

---

## 3. Terminology Contract (UI Copy)

Internal crypto/core terms MUST NOT leak into user-facing labels.

| Concept | Use in UI (MUST) | Avoid in UI (MUST NOT) |
| --- | --- | --- |
| Backup encryption recipient | **Unlock method** / **Protection method** | Recipient, Slot |
| Hardware FIDO2 factor | **Security key** | Hardware, FIDO token |
| File picker for import | **Choose file…** | Choose plaintext export file |
| Loading personal vaults | *(automatic; no button)* | Load personal vaults |
| Local SQLite copy | **Local snapshot** | SQLite snapshot file path in primary copy |

---

## 4. Cross-Cutting Interaction Rules

1. **Automatic target discovery:** Personal vaults and storages MUST be loaded automatically when the section opens (or lazily when an inline flow needs them). Never require a manual "Load" button.
2. **Smart single-item defaults:** Whenever a selector has exactly 1 option (e.g., 1 personal vault, 1 unlock method in an archive, 1 storage inside an archive), clients MUST preselect it automatically and render it as a static summary label rather than a dropdown.
3. **Contextual confirmation:** Step-up authorization (device password / security key / biometrics) and destructive confirmations MUST expand inline inside the card that triggered them — never in another section.
4. **Clean cancellation & cleanup:** Leaving the section, locking the app, or starting another flow MUST cancel any in-flight backup/import/export session handle and zeroize in-memory secret inputs.
5. **Busy state:** While an operation runs, conflicting actions MUST be disabled and progress MUST be shown inside the active card.

---

## 5. Section Contracts

### 5.1 Encrypted Backup *(Primary / Recommended)*

- **Description:** *"Portable encrypted `.zann` archive protected by a passphrase, security key, or biometrics."*
- **Collapsed controls:**
  - **Create encrypted backup** — primary/suggested button (`Suggested` in COSMIC, `.borderedProminent` in SwiftUI).
  - **Verify or restore** — standard button.

#### Inline Flow: Create Encrypted Backup
1. Shows unlock method selector (`Passphrase`, `Security key`, `Biometrics` — only methods supported on the device) and its credential inputs.
2. Shows already-added unlock methods as a numbered list (e.g., `1. Passphrase`, `2. Security key`) with `+ Add another method` up to the core limit.
3. **Single-passphrase fast path (MUST):** If the user selects `Passphrase`, enters a non-empty passphrase, and clicks **Save backup…** without first clicking **Add method**, the client MUST automatically register that passphrase as the unlock method before opening the save dialog and exporting.
4. If no method is added and the current input is empty, **Save backup…** MUST be disabled (or explain that at least one unlock method is required).
5. Actions: **Save backup…** (`Suggested`) and **Cancel**.
6. On completion: show a concise inline summary (e.g., saved file path / item count) and close the input form.

#### Inline Flow: Verify or Restore
1. Clicking **Verify or restore** MUST open the native file picker immediately (no intermediate inline "Choose file" step).
2. If the user cancels the file picker, nothing expands on the page.
3. Once a `.zann` file is selected and its header is read:
   - If the archive has 1 unlock method, preselect it and show its credential input directly (no dropdown).
   - If >1 unlock method, show a dropdown of available methods.
   - Action: **Unlock & verify** (`Suggested`) + **Cancel**.
4. After successful unlock & verification:
   - Show verification result (e.g., *"Verified: 142 items"*).
   - Show source storage (static label if 1, dropdown if >1) and target storage (dropdown with `name · server · account` context; static label if 1).
   - Actions: **Restore** (`Suggested`) and **Done** (allowing verify-only users to exit cleanly without restoring).

---

### 5.2 Import

Unified entry point for bringing external data into Zann.

- **Description:** *"Bring passwords or passkeys from another manager into a personal vault."*
- **Collapsed control:** **Import from file…** (standard button).

#### Inline Flow: Import
1. **Source format** (dropdown — never a vertical list of radio buttons):
   - `Apple Passwords (CSV)`
   - `Passkeys — FIDO CXF`
   - `Passkeys — Bitwarden JSON`
   - `Passkeys — KeePassXC (.passkey)`
   - `Passkeys — KeePass XML`
2. **Target vault / storage:** Auto-loaded; preselected when 1 target exists (shown as a static label like *"Into: Personal"*), dropdown when >1. If no eligible target exists, show a calm empty state explaining why import is unavailable.
3. **Choose file…** button opens the native file picker and runs core preflight.
4. **Preflight preview:** Shows exact counts (ready to import, duplicates/skipped, invalid rows) and a calm reminder: *"Delete the source file after import if it is unencrypted."*
5. Actions: **Import** (`Suggested`, enabled only when a valid preflight and target exist) and **Cancel**.
6. On completion: show concise import summary (imported, renamed/skipped, invalid).

---

### 5.3 Unencrypted Export

Visually distinct, clearly labeled as unencrypted.

- **Description:** *"Unencrypted files expose your secrets to anyone with access to them. Prefer an encrypted backup for storage, and delete exported files when finished."*
- **Collapsed rows:**
  - **Export vault (JSON)** — *"All items as unencrypted JSON"* → **Export…**
  - **Export passkeys (FIDO CXF)** — *"Passkeys from a personal vault"* → **Export…**

#### Inline Flow: Step-Up Export Confirmation
1. Clicking either **Export…** button expands the confirmation form **inside the Unencrypted Export card**.
2. The form MUST explicitly state what is being exported:
   - JSON: *"Exporting all items as unencrypted JSON."*
   - CXF: *"Exporting passkeys as unencrypted FIDO CXF"* + target personal vault (static label if 1, dropdown if >1).
3. Renders step-up authentication controls according to the core's `ExportSecurity` policy (device password, plus security key or biometrics when strict policy is enabled). Export policy configuration itself remains in **Settings → Security**.
4. Actions: **Confirm & save…** (`Suggested`) and **Cancel**.
5. After authorization succeeds, opens the native save dialog (or writes to the configured path) and displays a concise completion summary.

---

### 5.4 Device Recovery

Local resilience tools scoped to the current device.

- **Description:** *"Local encrypted snapshots and integrity checks for this device."*
- **Local snapshots:**
  - Shows a concise status line (e.g., *"Last snapshot: <timestamp>"* or *"No snapshots yet"*) and **Take snapshot** button.
  - Lists up to 5 recent snapshots (timestamp + size) with a **Restore** action per row.
  - Clicking **Restore** expands an inline 2-step confirmation directly under the snapshot list:
    - Copy: *"Replace this device's data with the snapshot from `<timestamp>`? Changes made since then on this device will be removed. The current state is snapshotted first so this restore can be undone."*
    - Actions: **Restore** (`Destructive`) and **Cancel**.
  - Raw filesystem paths to the SQLite database MUST NOT be shown in primary UI copy (advanced users can access the data directory via **Settings → About → Open data folder**).
- **Database integrity:**
  - Description: *"Decrypts every item and verifies its checksum."*
  - Action: **Check integrity** button.
  - Inline result: either *"All N items in M vault(s) are intact"* or readable count + up to 5 problem entries.

---

## 6. Acceptance Criteria (DoD)

- [ ] Settings has a single **Backups & Data** section with the 4 grouped cards in the specified order.
- [ ] At most one inline flow is open at any time; opening another cancels the previous and zeroizes secrets.
- [ ] No "Load personal vaults" button exists anywhere in the UI.
- [ ] Single-option selectors (vaults, archive unlock methods, archive storages) are preselected and shown as labels, not dropdowns.
- [ ] **Verify or restore** opens the native file picker immediately on click; cancelling the picker leaves the card collapsed.
- [ ] **Create encrypted backup** accepts a single typed passphrase directly on **Save backup…** without requiring a separate **Add method** click.
- [ ] Passkey import formats use a dropdown inside the unified **Import** card; button copy never says *"Choose plaintext export file"*.
- [ ] Both **Export vault (JSON)** and **Export passkeys (FIDO CXF)** open step-up confirmation inline inside the **Unencrypted Export** card.
- [ ] Snapshot restore requires inline two-step confirmation with a destructive confirm button and undo guarantee copy.
