# Layout and Responsive Behavior Spec - zann

## Goals and Invariants

- MUST: Preserve the information architecture (vaults/shared vaults, list, details, status) at any width.
- MUST: Keep primary actions reachable: search, create, sync status, lock/unlock.
- MUST: Status clarity (sync/lock/conflict) is always visible without deep navigation.
- SHOULD: Keep "where am I" context (selected vault/item) across layout changes.

## Primary Surfaces

- Phone portrait
- Phone landscape
- Tablet (compact/regular)
- Desktop narrow
- Desktop medium
- Desktop wide

## Panels and Roles

- Navigation: vaults, shared vaults, alerts, audit.
- Items list: item rows, filters, selection, conflict badges.
- Detail view: item fields, reveal/copy actions, TOTP, attachments (if/when enabled).
- Inspector / right rail: metadata, history, audit, participants, sync status.
- Global toolbar: search, create, lock/unlock; sync status may sit here or beside the sidebar vault context.

## Desktop Vault Home Contract

This section is normative for every desktop client. Toolkits may render native
controls, but they MUST preserve the same information architecture and region
ownership.

- MUST: Use the semantic order `navigation sidebar -> items list -> item detail`.
- MUST: Put storage and vault selectors in the navigation sidebar, before
  categories and folders. They are context, not list filters.
- MUST: Keep search and list pagination in the items workspace, not the
  navigation sidebar.
- Native desktop shells place the compact storage sync indicator beside the
  sidebar's server/account selector: server/account with sync above, vault
  below. Details and sync actions open in a nonmodal popover; a single vault
  shows its name instead of a selector.
- Desktop clients keep cached content usable during network synchronization. Sync
  progress stays in the server indicator; errors and recovery actions belong
  to its popover, without blocking the workspace or inserting a status banner.
  Server/vault selectors remain usable during network sync. Progress belongs
  to the storage being synced; completion must preserve explicit navigation,
  including when the user leaves a context and returns before an old read ends.
- Opening sync details never starts a synchronization. The popover exposes the
  shared sync state, server address, last confirmed sync, failure details and
  explicit Sync now / Reconnect / recovery actions. Progress and failures stay
  with their source storage and never appear as list-workspace banners.
- On a new device, desktop clients show an explicit first-sync explanation before the
  first cache exists. Committed catalog metadata exposes server/vault navigation
  immediately; committed pull pages progressively populate the current list.
  An unfinished first pull must not be presented as an empty vault. Subsequent
  background sync keeps the compact sidebar indicator and usable cached content.
- Desktop clients keep the detail layout stable while replacing an item. Retained
  content is masked and inactive until the requested item is ready; reveal and
  copy feedback never carry across selections.
- Item selection updates immediately. Replacement reads cancel superseded work;
  late successes and failures cannot change a newer selection or context.
  Leaving the selected item's category or search results clears its detail.
- On macOS, selecting multiple rows replaces the detail with a count and
  actions for the group. Select All in the list includes unloaded matches.
  Changing a filter clears a group. Esc deselects while the list has focus.
- After unlock, search covers the selected vault, including items beyond the loaded
  page. Terms can match different field labels on one item. Results show the
  title and matching labels, or a generic note marker for a note-text match.
- Native screens use the device's regional short date and clock settings for displayed
  dates, including item history, security-key enrollment and snapshots. Sync details
  show only the time for a sync on the current local day. Other syncs include the date.
- The optional Date modified filter includes both selected calendar days in the device's
  time zone. The vault applies it to browsing, search, counts and pagination. Clearing
  the dates preserves the search text. Opening another vault resets both.
- Empty lists distinguish loading, no search matches and an empty category.
  Search offers Clear search; an empty category offers its canonical creation
  action when available (never in Trash). A pending page is not an empty vault.
  A background sync error must not hide these local list states or their actions;
  a failed list read is a separate state from a failed network synchronization.
- MUST: Keep reveal, copy, TOTP and item actions in the detail workspace.
- SHOULD: Hide the vault selector when the current storage has only one vault;
  hiding it MUST NOT move controls between semantic regions.
- MUST: A vault switch clears stale item detail, loads the selected vault's
  first page and updates category/folder counts as one visible transition.
- COSMIC password creation requires a matching confirmation before submission.
  Unlock uses one password field. Keyboard focus starts in the password field;
  Enter advances to confirmation during creation and submits during unlock.
- COSMIC commands expose create, edit, sync and search using `Ctrl` shortcuts,
  with the same admission as their visible
  controls. Commands cannot open a hidden editor behind Settings or another draft.
- In COSMIC, the filter beside search narrows the loaded results by folder
  (including descendants). A category or folder with no matches offers a
  return to all matching items without dropping the query. Show an exact
  match count only when there are no outstanding pages.
- In the search field, Up and Down move the highlight. Enter opens the
  result and moves focus to the row. Only a loaded, selected card in the
  active vault accepts Alt+1 (username), Alt+2 (password) and Alt+3 (current
  one-time code). Copying never reveals a masked field. A checkmark and
  message acknowledge the copy without including the value. Show the
  configured clipboard timeout only when automatic clearing is enabled.
- COSMIC shows the compositor's active keyboard layout and Caps Lock state in a
  reserved header slot on password entry screens (unlock, master-password creation,
  and server sign-in). English layouts and their variants are hidden; Caps Lock is
  shown only while enabled. Layout is read from the COSMIC keyboard-layout protocol,
  never inferred from typed secret text. Unavailable platform status is explicit;
  no guessed layout is displayed.
- MUST: Transient input state (held modifiers, hover, focus, loading hints,
  copy/reveal feedback) MUST NOT insert or remove layout rows or resize columns.
  Use an overlay, reserved slot or style-only change if feedback is necessary.
- MUST: The whole value surface is the copy target. Hover and successful-copy
  feedback SHOULD style that same surface without changing its text or geometry.
- MUST: Holding `Option`/`Alt` on macOS or `Shift` on Linux and Windows may
  reveal masked values only while held. Releasing it or losing window focus
  hides them without changing persistent reveal state. Linux and Windows MUST
  NOT bind this behavior to `Alt`, because it participates in app switching.

COSMIC is the reference client for region placement. SwiftUI and other native
clients SHOULD use platform-native controls inside the same semantic regions.

## Breakpoint Rules (Layout Table)

| Surface | Navigation | Items list | Detail view | Inspector/right rail | Global toolbar |
| --- | --- | --- | --- | --- | --- |
| Phone portrait | Collapsed to top-level menu | Full-screen list | Full-screen detail (push) | Hidden or modal | Sticky top |
| Phone landscape | Drawer/overlay | Full-screen list | Full-screen detail (push) | Hidden or modal | Sticky top |
| Tablet compact | Collapsible sidebar | List + detail (stacked) | Primary area | Hidden or modal | Top |
| Tablet regular | Sidebar visible | List + detail (split) | Primary area | Optional rail | Top |
| Desktop narrow | Sidebar collapsible | List + detail (split) | Primary area | Hidden or modal | Top |
| Desktop medium | Sidebar visible | List + detail (split) | Primary area | Right rail visible | Top |
| Desktop wide | Sidebar visible | List + detail (split) | Primary area | Right rail persistent | Top |

## Apple mobile workspace (#275)

- iPhone, compact iPad windows and accessibility Dynamic Type use a native
  navigation stack: vault context -> searchable item list -> selected detail.
  Back returns to the preceding region without clearing the selected item.
- Regular iPad windows of at least 900 points use sidebar/list/detail columns.
  This native container threshold reserves usable column widths; it does not
  change category, filtering or item-selection policy in the shared core.
- Storage and vault pickers precede categories/folders in the context region.
  The list owns search and pagination. Create/edit, sync status, lock and
  in-app settings are touch controls with at least 44-point hit regions.
- One navigation state retains the compact route and first visible list item
  while switching between columns and stack. Vault/item selection and the
  editor draft remain in the existing shared Apple models. Opening settings or
  rotating must not reconstruct those models or save/discard the draft.
- The mobile editor is a full-screen form, centered at a comfortable width on
  iPad, with scrolling fields and reachable Save/Cancel above the software
  keyboard. It stays outside the adaptive column/stack branch. Connect/unlock
  forms scroll within safe areas and do not impose desktop minimum widths.
- Large text places labels above detail/editor values. Standard font metrics
  and wrapping are preserved; touch targets and screen-reader names do not
  depend on hover or a hardware keyboard. A masked value's accessibility value
  is the shared fixed mask, until an explicit reveal.
- Reveal/copy feedback resets on selection, focus loss, layout geometry change
  and lock. Editor values survive geometry changes; only their temporary
  reveal state resets. Auto-hide uses the configured shared device preference.
- Mobile settings reuse the same device preference controls and persistence
  as macOS. Desktop-only window, Dock and browser IPC controls stay on macOS.
- Trash navigation uses shared category projections. The macOS group actions
  stay outside the mobile layout.

UI verification captures both families in portrait/landscape, scrolled lists,
masked detail, editor drafts with a keyboard, accessibility text and settings.
The Debug-only UI fixture uses a fresh temporary synthetic replica and the
existing test ports; Release excludes it. CI retains screenshot attachments
on successful runs as well as failures. Actual screenshot inspection and a
VoiceOver/device pass remain acceptance work when no local iOS runtime exists.

## Transitions and Context Preservation

- MUST: Keep selected vault and item when resizing/rotating.
- MUST: Preserve list scroll position on layout change.
- SHOULD: Keep detail scroll position when the detail view remains visible.
- MUST: Open modals remain open and centered across resize.
- SHOULD: If a panel collapses, preserve its state for when it reopens.

## Density, Typography, and Truncation

- MUST: Minimum hit target size applies in all layouts.
- SHOULD: Prefer truncation with tooltips in dense views; allow wrapping in detail view.
- MUST: Define minimum column widths for list/table layouts; avoid zero-width columns.
- SHOULD: Use compact/comfortable density presets on desktop if supported.
- SHOULD: An item list row shows a caption under its title: the item's
  subtitle (who or where it is for, e.g. a login's username or host), then
  its folder, as `zann-ui-core::item_caption` joins them; never the full path
  that repeats the title, and never a secret field. The core takes the
  subtitle from non-secret payload fields (`zann-core::item_subtitle`).
- SHOULD: When the detail column is too narrow for a label beside its value,
  every field row puts its label above the value; rows never mix the two.

## Security Constraints

- MUST: Secrets remain masked by default in all layouts.
- MUST: A masked value shows `zann-ui-core`'s fixed-width `MASKED_VALUE`,
  never a mask whose length follows the secret.
- MUST: No auto-reveal on resize, rotate, or layout switch.
- SHOULD: Avoid showing sensitive columns (e.g., password/TOTP) in narrow list modes.
- MUST: Clipboard/reveal actions require explicit user action in all layouts.

## Cross-client Conformance

- A layout-affecting change MUST update this specification before or together
  with client code.
- The change MUST be checked against every shipping GUI client. Implement it in
  the same change, or record a time-bounded waiver with owner and rationale.
- Each client MUST have state-level tests for context preservation and secret
  visibility. Release UI checks SHOULD capture Vault Home at narrow, medium and
  wide desktop widths.
- Reviewers MUST verify semantic region ownership, not pixel identity. Shared
  geometry belongs in `zann-ui-core`; native widget appearance remains local.

## Item editing and history in native desktop clients

- Create/edit and history occupy the detail workspace while preserving the
  navigation and list columns. COSMIC and Apple render native forms and
  history controls in the same semantic region.
- On macOS, the History button in the selected card’s toolbar opens up to 20
  events. The preview sits beside the list when there is room and below it
  in a narrow detail column. Event timestamps use the system’s regional format.
- In COSMIC, create focuses the editable title in the header while edit opens
  calmly without grabbing focus on the title. The header combines the item icon
  (with rounded favicon corners), editable title, type subtitle (or type picker
  on create), and sticky Cancel / Save actions aligned to the card's right edge.
  Ctrl+S saves. Escape closes the generator first, then requests confirmation
  before discarding changes. Escape in that confirmation resumes editing. After
  a local save or history restore, keep the query, category and folder. If the
  item leaves the results, clear the stale card and offer to show the saved
  item.
- Native desktop item editors group standard credentials, websites, and custom
  fields on a shared card surface separated by thin dividers, using a uniform
  horizontal label-value grid on wide panes (`>= 420px`) and stacking labels
  above values on narrow panes:
  - Single-line field wells share uniform height and left/right edges across
    `Username`, `Password`, `Website`, custom fields, and `Folder`, with subtle
    at-rest affordance, hover highlight, and clear accent focus.
  - Password/secret inputs keep the reveal toggle inside the right edge and use
    a compact die icon in the trailing action column to open the generator.
  - Login websites render as one compact block labelled `Website` with dimmed
    scheme / highlighted host (`zann-ui-core::field_format::split_url_parts`),
    an inline muted autofill rule picker inside the well, an always-visible HTTP
    autofill warning (`website_autofill_blocked_http`), and `Remove website` in
    the trailing `⋯` menu.
  - Existing custom fields follow the same horizontal row rhythm with a
    trailing `⋯` menu (`Rename`, `Field type`, `Generate password`, `Delete`);
    newly added custom fields open immediately in expanded edit mode.
  - Add controls collapse to at most two dropdown menus below the main card
    (`+ Add website` for login items, and `+ Add field` for missing schema
    fields plus custom fields).
  - `Folder` sits below as an aligned metadata row; when existing folders are
    present, its placeholder reads `No folder` with an inline folder picker
    inside the field well while retaining free-text entry.
  - Inputs must remain usable at 1200×700 logical pixels with all three columns
    visible. COSMIC caps detail/editor content at 640–800 logical pixels and
    Settings sections at 960; growing the window leaves breathing room instead
    of stretching fields.
  - Apple (`apps/apple`) alignment with this unified editor composition and
    shared `zann-ffi` URL/HTTP helpers is tracked in issue #330.

## Device unlock in native desktop clients

- The device unlock screen uses a centered, calm composition on the window
  canvas without extra framing cards: the keyhole mark at top (with a small
  golden hardware-key badge while waiting on or retrying a security key),
  centered title, a single short instruction line (`unlock.deviceHelp`), and
  an unobtrusive text-only `Accounts and recovery` action below.
- Hardware-key / remembered unlock and password verification MUST remain
  distinct UI states (`WaitingKey`, `KeyFailed`, `Password`, `CheckingPassword`):
  - While waiting for a hardware security key (`WaitingKey`), hide the password
    input and show `Touch your security key.` with `Use password instead`
    (also triggered by `Escape`) and an active `Accounts and recovery` link.
    Never show a generic `Processing` banner during user-wait or show
    hardware-key prompts during password verification (`CheckingPassword`).
  - Cancelling `WaitingKey` (via `Use password instead`, `Escape`, or
    `Accounts and recovery`) MUST fail closed: cancel the UI operation token
    (`zann_flows::unlock::Operations::cancel`) and lock/advance the local vault
    context generation so a late hardware-key touch cannot unlock the vault.
  - When the security key times out or fails (`KeyFailed`), present plain copy
    (`Security key did not respond.`) with `Try again` and `Use password
    instead` — no raw technical errors and no automatic infinite retries.
- In password mode (`Password`), pair the password well with a compact trailing
  arrow submit action (Enter submits), embed keyboard layout (`RU`, `KA`, etc.)
  and amber Caps Lock indicators directly inside the password well, and offer a
  quiet `Use security key` / `Use saved unlock` action below when armed.
- Initial setup (`Create` / `AccountCreate`) retains the full explanatory help
  copy (`unlock.deviceCreateHelp`), confirmation field, and strength feedback.
- Apple (`apps/apple`) visual alignment of `MasterPasswordView` with this
  centered composition is tracked in issue #330.
- Domain-only item titles may display decoded IDNA names. COSMIC keeps the stored
  ASCII spelling available in a tooltip; display never changes matching or identity.
- Local history snapshots are labelled as saved on this device, never as an active
  synchronization. An open history list refreshes metadata after successful sync
  while preserving the selected preview and its masking state.
- Field templates come from `schemas/item_types.json`. Draft validation and
  payload construction for Rust clients belong to `zann-ui-core::item_editor`.
- Duplicate or invalid field keys prevent submission. Editing preserves typed
  field metadata and payload extras. Unmasked multiline fields use a text area.
- Editor reveals use the configured auto-hide timer and hide on window focus
  loss. Locking destroys the draft; stale asynchronous completions cannot put
  a previous screen's secrets into the new screen.
- Restoring a history version requires explicit confirmation. Selecting another
  version discards its previous preview before loading the new one.
- Closing a desktop window to tray follows its configured preference. If the
  tray becomes unavailable, a hidden COSMIC window is reopened; the configured
  lock-on-hidden policy applies before closing the window. Reopening from the
  tray preserves whether the COSMIC window was maximized.
- macOS keeps running when its window closes and provides Open, Lock and Quit
  through its menu-bar icon. Opening restores the single main window; idle
  lock and clear-on-exit remain active while no window is visible.
