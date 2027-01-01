---
title: Chromium extension
description: Build, install and pair the Chromium browser extension.
---

# Chromium extension (#25)

`apps/extension` is a Manifest V3 toolbar popup with an optional HTTPS
field chooser. It connects only to the local
`com.rlyeh.zann` native host from [#199](browser-ipc.md), never to a server.
It implements password/TOTP fill, explicit review-and-save capture, and a local
password generator. Firefox packaging and Chrome Web Store publication remain
separate distribution work; this build targets Chromium on Linux and macOS.

## Build and load

Use Rust 1.92.0, Node 24 and the lockfiles in this repository:

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.132 --locked
node apps/extension/build.mjs
cargo build -p zann-native-host --locked
```

The dependency-free runtime is emitted to `apps/extension/dist`. The build uses
Cargo.lock, a fixed wasm-bindgen ABI/tool version, canonical Rust IPC/crypto, and
packaged JS/CSS/assets only. Playwright is a pinned development-only dependency.
Do not commit generated WASM/glue or the unpacked distribution.

1. Open `chrome://extensions`, enable Developer mode, choose **Load unpacked**,
   and select `apps/extension/dist`. Copy its actual Chromium extension ID.
2. Install the native manifest for that ID using an existing private resolved
   Zann client root and the browser's real manifest directory. For example:

   ```sh
   target/debug/zann-native-host install /absolute/zann/root /absolute/browser/NativeMessagingHosts chromium ACTUAL_EXTENSION_ID
   ```

   Chromium IDs are exactly 32 lowercase characters `a`–`p`. Use the OS/browser
   directory from [Chrome's native messaging documentation](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging).
   The installer never discovers HOME, widens an allowlist, or overwrites a
   conflicting operator file. It records the absolute executable location;
   rebuild/moving a binary does not silently relocate an installed manifest.
3. Open the native macOS/COSMIC client on that same root. In **Settings → Browser
   connections**, click **Connect browser** to display a one-time six-digit code.
   Click **Copy code** beside the code. Both desktop clients check that the code
   is still active and use your clipboard clearing preferences. COSMIC also
   shows the remaining time.
4. Paste that code in the extension and click **Connect**. It expires in
   two minutes and permits five attempts total. A new native code replaces the
   previous one. Successful PAKE pairing consumes the code, saves native trust
   and installs the authenticated server pin in extension storage; the popup
   reconnects using that pin. No key copying/comparison or extra approval step.
5. Unlock and choose a vault in the native app. On an HTTPS login page, invoke
   the toolbar popup and click a matching login. The main document and its sole
   sign-in form need no selector; multiple forms require an explicit choice.
   The popup shows the first ranked page as soon as it is ready and loads
   the remaining logins and icons automatically. Optional TOTP fills a
   visible `autocomplete="one-time-code"` input in that
   form. Filling never submits or clicks the page.

Identity creation, authenticated pin publication and forgetting serialize across popup windows
using the browser Web Locks API. Stale snapshots refuse rather than replacing a
newer identity; Forget installs the new identity with one atomic storage write.

Pairing survives extension updates as long as its local storage and extension ID
are retained. Clearing extension storage or changing the ID requires pairing
again. **Forget this connection** explicitly discards the client identity/pin;
revoke the old key in native Settings as well. A different server key is never
accepted automatically. Missing host/daemon, locked vault and pairing refusal
are visible states with an explicit reconnect action, not a cloud fallback.

## Suggestions beside fields

Open the Zann toolbar popup and select **Settings → Field suggestions → Enable
on all HTTPS sites**. Accept Chrome’s permission prompt once. To limit access
to a single HTTPS hostname, use **This site → Enable on this site** instead.
Exact-host grants cover all ports on that hostname. Passkey handling requires
an exact-host grant even when field suggestions are enabled globally.

Use **Add website** in Zann to associate more sites with the same login.
Each URL matches its own host, scheme and port by default. To include sibling
subdomains, choose **Autofill matching → Domain including subdomains** on that
row. Choose **SSO · never fill** for a portal that redirects to your identity provider.
[Website rules](autofill.md) apply to both suggestions and fill.

On an enabled site, Zann preloads the hidden chooser when it detects a visible
password or one-time-code field. On login and OTP forms a paired browser
sends the browser-observed site context to the local daemon before focus,
even when the user never opens the list. It prepares the first ranked page
and icons in memory. Reopening suggestions in the same active document
reuses the loaded rows and icons. Passwords and OTP values still require
explicit selection.
Focus a visible username/password field. Zann places its
key button at the field and opens matching accounts above/below it. Click a
login or use arrows and Enter; successful filling, Escape or an outside click
closes the chooser. The compact chooser is 320 CSS pixels wide (clamped to the
viewport), with 48-pixel account rows and height measured from its content;
three accounts take 188 pixels rather than the previous fixed 320. Username is
primary, record title secondary; long labels truncate visually but retain full
accessible text/tooltips. The key is a packaged SVG, not a font glyph. There is
no permanent keyboard hint, per-row return arrow, footer or TOTP checkbox.

Actions follow the focused field. A login/current-password field offers saved
accounts; an `autocomplete="new-password"` field offers **Create password → Use
password**, without login results or a native-vault dependency. An
`autocomplete="one-time-code"` field offers account selection with a 2FA label
and writes only its code, preserving username/password fields. Standalone OTP
forms are supported. The isolated DOM adapter owns/rechecks the field context;
the worker refuses actions inappropriate for that context. An entry without a
TOTP code reports an error instead of filling anything. The existing signed
native fill response still bundles password plus optional code: in OTP mode the
worker clears the unused password before injection and releases only the code
to DOM. Neither value enters the chooser or persistent extension storage.
Unlock/pair in the native application/toolbar if requested, then retry search.
Save remains the existing toolbar review flow below.

**Turn off all-sites suggestions** returns field suggestions to individually
granted sites. **Disable on this site** removes the individual grant. Chrome's extension site settings can revoke it too. Grants and dynamic
script registrations are Chrome-owned; extension storage has no duplicate host
list. Top-document forms only are supported inline; the toolbar's explicit
same-origin frame selection remains available. No default host access is granted.
Permission events register/install the adapter in the worker, even if Chrome's
consent sheet closes the toolbar popup. Activating an already-open granted tab
installs idempotently. Native/locked-vault errors preserve the admitted chooser's
retry action; they do not get confused with iframe admission failures.

## Split sign-in

Select an account on the email or username step. Press Next on the site
yourself and select the account again for the password or verification
code. Each selection applies only to the current step. This works across
page loads and in-place form changes. Refresh an open toolbar popup after
a form change. For a combined form, select the checkbox to include a code.

A standalone identifier qualifies through username autocomplete or a login
hint. Email alone needs nearby sign-in or continuation text. Subscription,
search and registration hints suppress standalone suggestions. If there is
no recognized form, selecting a matching toolbar row copies its username
to the clipboard. Chrome controls clipboard access. The extension does
not read or automatically clear the clipboard. **Link website** remains
available on a form-free page.

On granted sites the listener starts at `document_start`. Clicking a field
that already has focus can open the chooser while the page is loading.
Username-only forms do not trigger a speculative lookup. Before copying
or inserting a username, the extension checks the current native login
revision and browser document. Neither action requests a password or
updates saved usage.

After an insertion the worker remembers one opaque login ID per tab for
up to two minutes, across at most 64 tabs. This hint applies only to the
same HTTPS origin, pairing, storage, vault and selection generation. A
worker restart discards it. Rust ranks the current admitted rows with a
temporary usage projection. Match quality still has priority. A link to
an SSO portal does not authorize filling there.

## Link a website

On an HTTPS site, open the toolbar and choose **Link website**, even if there
are no sign-in fields. Search by login name or folder in the selected desktop
vault. Choose the matching path and a sign-in method, check the displayed
website, then confirm with **Link website**.

- **Through SSO** saves a portal link and blocks filling this login on the portal.
  Add the identity provider separately with password filling enabled.
- **With a password** allows this login on the displayed HTTPS host and port.
  Filling still requires a separate action.

Only the origin is saved. No form values are captured. The review expires
after 30 seconds. Repeat the search if needed. Password and SSO links share the
256 KiB limit for the whole item. There is no website count limit.
To change an existing rule, edit the login in the native app.

## Save and generate

**Save login → Read selected form** reads only the selected form into a transient
masked review. Name the login, edit it if needed, then confirm saving. The request
contains typed title/username/password, a browser-observed context and the native
selection generation from the last query. Native code checks that selection
again under its context lease. It saves only the canonical HTTPS origin, stripping
path/query/fragment, and creates a new login through the same atomic
item/history/pending transaction used by native creation. Existing paths are
refused; capture does not update an existing credential or infer another vault.

Capture is manual: no submit interception, background page reads or prompt
injected into a site's document. Save errors after dispatch can be ambiguous;
check the native vault before another explicit save. Requests are never replayed
automatically, including after a native timeout or reconnect.

The generator projects `zann-ui-core::generator` through WASM, sharing the native
password policy and fallible OS entropy. It enables letters and digits plus the
optional symbol class, includes every selected class and shuffles the result.
The generated value remains transient until an explicit fill or save action.

## Permissions and hostile-page boundary

| Permission / CSP | Purpose |
| --- | --- |
| `activeTab` | Temporary page access following the toolbar action; independent of optional persistent grants. |
| `scripting` | Shared bounded isolated-world inspection/insertion and dynamic top-document content registration on granted hosts. |
| Optional `https://*/*` | The user can grant a single hostname or enable field suggestions on all HTTPS sites. The broad grant registers only the top-document isolated field adapter. |
| `webNavigation` | Privileged frame URLs and stable document IDs; a page never supplies its claimed origin. |
| `nativeMessaging` | Launch the one registered local framing bridge. |
| `storage` | Persist versioned pairing identity/server pin and bounded opaque successful-fill MRU in `storage.local`, restricted to `TRUSTED_CONTEXTS`; never sync storage. |
| `script-src 'self' 'wasm-unsafe-eval'` | Execute packaged WASM and scripts. No JS eval or inline/remote code. Only `inline.html` is web accessible (dynamic URL); internal packaged resources remain private. HTTPS frame ancestors admit the chooser; no external messaging. |

Rust validates same-origin frame context and secure URL policy before any query,
fill or save. Before each DOM operation, Chrome's tab/top/frame URL and document
ID must still match the selection. Injection targets `documentIds`, not a reused
frame number; isolated code additionally checks URL continuity before insertion,
including same-document SPA changes. Mutation disconnecting a selected field
invalidates the chooser; toolbar actions on stale references refuse.

The inline iframe uses packaged extension code and its own internal runtime port,
never a window `postMessage` bridge. The worker admits a content producer by
extension ID, tab, top frame, stable document ID, current browser-observed URL
and an effective field-suggestion grant. A one-use random token binds the iframe port.
Its runtime sender must be an extension iframe in that same tab with a document
ID, and its packaged code reports the read-only browser `ancestorOrigins` (one
ancestor, the expected top origin). Chrome excludes extension-origin subframes
from `webNavigation`; the top document remains verified through that API.
`sender.url` is not used as the current page URL after `history.pushState`.
Metadata goes only to the admitted extension iframe. Secret values bypass it:
the worker sends them directly through the existing checked isolated injection.
Trusted chooser clicks or trusted key events in the adapter initiate release;
a page-script click or runtime/URL/gesture claim is not authority.

The iframe prevents page reads and CSS interference, but remains embedded in a
hostile document: a page can overlay, move or imitate it. Neither closed shadow,
`isTrusted`, random capabilities nor correct matching eliminates clickjacking.
This accepted tradeoff replaces the initial toolbar-only rule in ADR 0007;
users who do not grant a site keep the `activeTab` toolbar workflow.

Inspection examines at most 5,000 elements, 100 open shadow roots and 200 visible
inputs. It excludes disabled, readonly, hidden, transparent and inert fields,
groups by form/root, and requires one unambiguous current password field
for password insertion. Before each write it checks the field references,
roles, types and autocomplete attributes again. Open
shadow DOM is supported; closed shadow roots, inaccessible/sandboxed documents,
unsupported form structures and cross-origin frames are refused. New-password
fields receive only explicitly generated values, not existing vault passwords.

On a visible top document the isolated adapter uses the same bounded inspection
for discovery. Until a candidate appears, it watches the document and open
shadow roots for form changes, combining mutations into one scan per 200 ms.
It watches visibility attributes only when a candidate is concealed. Discovery
creates no selection and reads no labels or values. It stops on detection,
focus on a supported field, inspection limit, hide or teardown.

After verifying the active document and grant, the worker can mount one hidden,
inert iframe. It loads the packaged UI and WASM and binds its internal port.
The unused mount token expires after ten seconds. For login passwords and OTP,
the worker reads the existing pairing without creating one. With a pinned
server it starts the ordinary native connection and lookup alongside iframe
startup. The worker reads profile usage for ranking and fetches icons for
up to 32 first-page labels. No later label page is requested before focus.
A form with only new-password fields needs just the local UI.

The extension frame must pass its own ancestor challenge before it can build
the disabled list and icon canvases. Both the owner and body are inert and
invisible. No field token, fill listener in the worker or password is needed
to prepare the list. The sender's tab ID lets the worker read the active
tab, navigation frames and site grant concurrently. An inline field
inspection waits for all three checks. The toolbar still discovers its
active tab before querying its frames.

For a staged list, a trusted primary pointer press on a candidate input
starts a stored pairing read and a fresh iframe ancestor challenge. The
press sends only an opening number. It cannot initiate a native request,
enable rows or show the iframe. Focus on the same input can join the
checks before the next timer task discards the attempt. A different input,
keyboard focus or an explicit icon opening needs its own challenge.

The isolated adapter scans the form once on focus. Its field kind is a
hint. The worker waits for both focus and successful admission, then
inspects the field in the current permitted document and checks the
current native index revision in parallel. A focus-triggered opening
requires that the anchor still has focus when the owner reveals the iframe.
The controls and parent stay inert until all checks succeed. A cancelled
opening cannot publish its results. Focus during preparation joins the
existing search. If focus wins the initial handshake race, the query starts
as an ordinary foreground search. It can seed the same cache after its
observer confirms the revision. Later pages start only after publication.

The cache belongs to the active document and lives independently
of the five-second request channel. A separate authenticated notification
port closes on index changes, lock, selection change, revocation or daemon
shutdown. Losing it clears the cache. It carries no updates or keepalives
after registration. Escape, outside clicks and successful fills park the
verified list. The worker pauses progressive loading between exchanges.
It keeps the complete ranked ID directory, already loaded public labels,
icons and the virtual list model. An in-flight page may finish. Reopening
rechecks the revision, then resumes any outstanding pages. Unconsumed
directory cursors never cross connections. Cancelling before verification
or during an unfinished fill discards the result.

The toolbar uses one ephemeral Noise channel for checking pending account
requests, searching and filling. The MV3 worker owns at most one native
request channel per inline document controller plus the passive subscription
while a prepared page exists. This costs one extra native host process until
the subscription ends. Public labels remain inside the worker and verified
extension frame. New-password fields skip lookup and discard the login list.
Closing hides the iframe immediately, removes the opening's action listener
and clears the field selection, generated values, filter, scroll position
and status. Parked controls are disabled.

Within one active document the loaded iframe, WASM module and internal Chrome
port can stay idle between openings. Each opening gets a new random ID and a
fresh ancestor check. Only a matching preparation ID can preserve staged
rows through the check. Other openings clear the UI first.
Preload uses `visibility: hidden` with no layer hint. The first admitted
reveal positions the owner with a translation and sets
`will-change: transform, opacity`. Closing preserves its viewport and
layer hint at zero opacity. The parent uses `inert` and
`pointer-events: none` while closed. After admission the body requests an opacity layer and the virtual
row window requests a transform layer. Parking sets the inert body to zero
opacity. Clearing the list removes both hints. Chromium controls layer
allocation and eviction.
The chooser reports a new height when the list, prompt or error is ready.
The parent applies changed heights immediately and still coalesces scroll
and viewport events with `requestAnimationFrame`. Messages for a previous
opening are ignored. The 60-second limit applies to each opening, with at most
16 document controllers. Tabs becoming inactive,
navigation/SPA changes, revoked grants, identity replacement and detached fields
cancel inline authority. A worker restart loses ephemeral state; a fresh focus
reconnects instead of recovering/replaying an operation. Draft/generated values clear on
focus loss, discard and errors. Fill values are not returned by the DOM adapter
or cached in storage. WASM-owned plaintext input/output temporaries are zeroized after crossing the
edge. JS/browser message copies cannot promise forensic memory
erasure; the profile's client signing seed is itself authority for an approved
pairing and must be revoked if the browser profile is compromised. Vault/master
keys and raw payloads never enter this boundary. The extension uses Chrome’s `favicon` permission to read local site icons.
Each authenticated matches page authorizes one icon exchange for its saved hosts.
Chrome pixel data is sampled to 16×16 RGBA8. Zann keeps the first available
icon per saved host and vault and projects it to the desktop list and the
extension. A browser cache miss leaves the stored icon intact. The exchange
carries fixed pixels and no network image URLs or encoded image files.

For a server-backed vault, normal sync copies saved icons to the same account's
other devices. Each member of a shared vault has their own icon collection.
Existing cached icons are picked up on sync in batches, using the hosts of
saved logins. Upgrade the server and both desktop clients to use replication.

The worker can reuse a preconnected channel in the same active document.
An operation can retain the channel once the first ranked page is ready
or a fill has succeeded. Each new
lookup and fill rechecks pairing identity. A cancelled operation, failure or
document invalidation closes the channel. The daemon disconnects idle channels
after five seconds. The worker also checks the same deadline from the last
request dispatch in case Chrome has yet to report disconnection. There are no
keepalive requests. A new lookup or explicit fill can authenticate **before
dispatch** if the channel expired. Dispatched operations are never retried.

Both surfaces use `zann-client::browser_ipc::LoginSearch`. Up to 32 candidates
can return their public labels in the first response. Larger searches first
read only the IDs and quality of admitted matches, scanning up to 1024
candidates per request. The browser ranks them once against a snapshot of
this profile's MRU. The history stays in the profile. The local daemon sees
the requested IDs in display order and rechecks each against the site and
vault selection. Each page contains up to 32 labels. A changed quality,
unexpected ID, repeated cursor, changed selection or failed page clears the
list. A fresh search starts from scratch.

The first page supports immediate fill. For a prepared page, icon capture
runs alongside notification registration before staging the labels. For
foreground results it starts after publication. Both paths use the current
page's single-use icon grant before requesting more labels. Foreground
actions pause the background loop and wait
only for a native exchange already underway. Closing aborts the loop and
discards any in-flight channel. Each fill still requires explicit user input
and checks the current encrypted record.

Browser document/URL identity is checked before and after every page. Navigation,
SPA URL changes, tab removal and closing the popup cancel the search and clear
metadata; no fill/save is automatically dispatched. The shared flow accepts only
monotonic elapsed time from the browser's `performance.now()` clock and has a
30-second deadline, at most 4,096 index pages and 8,192 unique matches.
Exceeding a bound ends the search with an explicit error.

## Verification

```sh
cd apps/extension
bun install --frozen-lockfile
bun run test
node node_modules/playwright/cli.js install chromium
bun run build
bun run test:browser
```

`test:browser` first builds the native host and the daemon fixture, so the
parallel test files never compile inside their startup window.

The Chromium integration test runs real packaged WASM, the native host process,
a Unix socket and a disposable daemon/vault. To avoid changing the developer's
browser registration, its test harness replaces only the browser's native host
launcher with a process bridge. The toolbar popup is opened as a tab: a test-only manifest
grants fixture hosts, and its tab query selects the fixture tab. URL/document
observations and injection still use actual Chrome APIs. The inline test also substitutes only the worker native launcher; its iframe,
runtime ports, browser document IDs, ancestor-origin checks, Rust search and
checked injection are real. These overrides never
enter the shipped package; toolbar permission granting and OS registration are
not claimed as automated end-to-end coverage. The installer has independent
scope/permissions/idempotency tests. Tests never open an existing browser profile.

Additional regressions cover pin refusal/poisoned client state, no fill on query,
password+TOTP insertion, explicit save, generator, complete automatic search across
empty/matching native pages, URL-change cancellation, storage
contents, no window/external message entry points, synthetic inline click refusal,
keyboard selection, inline TOTP/generation, detached nodes and SPA reattachment,
global and exact-host grant/revocation and registration unit tests, no replay after disconnect, selection
changes, and transaction rollback when pending-change insertion fails. CI builds
and uploads the unpacked artifact and runs the browser test on Linux.

Manual Chrome check (2026-11-14): loaded the unpacked update with the existing
native pairing; granted, revoked and re-enabled HTTPS localhost access through
Chrome's UI. A fresh local form showed all three fictional matching logins at
field focus. Selecting the test login filled previously empty username/password
fields and closed the chooser. Native auto-lock was visible as an explicit
unlock/retry state. Certificate interstitials and master-password entry were
handled by the user; no global certificate exception or CA was installed.

### Measuring browser latency

Run `npm run bench:browser` in `apps/extension` with the prerequisites above.
This manual benchmark builds release WASM, the native host and the daemon
fixture. It installs a Chromium native messaging manifest in a disposable
profile and uses Chrome's own `connectNative` launcher. Timing probes run only
in the temporary extension copy and report durations and counts. The vault
contains synthetic logins. Pairing, index warmup, fixture setup, Playwright
waits and the user's decision time are outside the measured intervals.

Each inline trial reloads the synthetic page before timing and measures two
consecutive openings with a fill and close between them. The first uses an
iframe preloaded in the new page before field focus. The second must retain
its frame object and performance time origin,
produce a fresh Element Timing entry and issue a revision check without
new search, label, icon, connection or pairing requests. Chromium reports
each text node only once. The disposable benchmark copy replaces just the
first username span on reactivation so that a retained row can be measured.
The shipping extension keeps the span when the order stays unchanged.
For two matches in 4096 logins, the first five measured trials include a
third opening after 5.5 seconds of
inactivity. It must use the same iframe and a new authenticated channel.
Five more trials delay the first focus by 5.5 seconds. Each must open a
replacement request connection only at focus and issue exactly one query in
total. The benchmark counts passive subscriptions separately. A regular
trial checks that the first page and its icons reached the hidden iframe
before focus, only one label page was fetched for 1024 matches, and a fresh
revision check completed between focus and publication. On each staged
opening the benchmark checks that the pointer-triggered pairing and
ancestry checks overlap. The field and revision checks must start after
focus and both early checks, and finish before publication.
Inline timing starts at field focus. Popup timing starts at navigation of
`popup.html` in a test tab with the fixture tab selected by the query shim.
Both end at Chromium's Element Timing render timestamp for the first login
text. The benchmark also records the first page size, the final label append
and icon delivery. Fill starts at a trusted row click and ends at the password input event,
with both fields verified afterwards. For the foreground inline case,
`clickToFrameTask` also samples a task after the next animation frame.
Physical display presentation, toolbar activation and cold worker startup
are outside this test. Headless rendering and automation can affect timings.

#### Pointer checks and the 120 Hz frame budget

Run `npm run bench:browser -- --trace-render --headed` on a desktop.
This release sample used windowed Chromium 145.0.7632.6 with Metal on
Apple M4 Pro, 1280 × 720 CSS pixels at scale factor 2. The measured
frame interval was about 8.33 ms. Each fixture had two warmups followed
by 15 first and 15 repeat openings. All times below start at field focus.
Cells show median / p90 in milliseconds. The two count columns show how
often the respective stage finished within 1000 / 120 ms.

| Logins | Matches | Opening | Worker publication | Submit to Viz | Within budget | Swap end | Within budget | Element Timing |
| ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | 2 | First | 2.5 / 2.9 | 7.34 / 8.10 | 14/15 | 15.96 / 16.32 | 0/15 | 26.6 / 29.6 |
| 512 | 2 | Repeat | 2.1 / 2.5 | 7.89 / 8.37 | 13/15 | 9.11 / 9.61 | 0/15 | 27.6 / 28.7 |
| 4096 | 1024 | First | 2.4 / 3.2 | 7.41 / 8.30 | 14/15 | 15.54 / 16.21 | 0/15 | 27.3 / 29.3 |
| 4096 | 1024 | Repeat | 1.9 / 2.1 | 7.90 / 8.41 | 13/15 | 9.70 / 10.23 | 0/15 | 28.1 / 30.6 |

Starting at pointerdown includes an extra 0.4–0.7 ms at the median.
With that starting point 36/60 submissions met the budget, compared
with 54/60 from focus. No presentation feedback or Element Timing entry
met the budget. These timestamps cannot establish physical display latency.

A control run disabled the early pointer handler in the disposable copy,
keeping the single form scan and post-focus validation. Worker publication
medians were 2.9 and 2.2 ms for two matches, 3.1 and 2.2 ms for 1024.
From focus, 53/60 submissions and 1/60 swaps met the budget. The small
difference in counts does not demonstrate a consistent display speedup.
Earlier traces measured swap completion, a later stage than submission.

#### Why the first swap completes later

The windowed release trace also reads the child viewport before focus
and after rendering. It matches `ReceiveCompositorFrameToStartDraw` by
renderer process and local ID to separate time in the Viz queue from
drawing. Medians for 15 pairs per fixture at 120 Hz follow. Heights are
CSS pixels. Times are independent medians in milliseconds.

| Matches | Opening | Viewport height | Submit to receipt | Receipt to draw | Draw to swap end | Focus to swap end | Focus to feedback | Focus to text |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | First | 72 → 140 | 0.06 | 7.86 | 0.53 | 16.01 | 26.34 | 28.40 |
| 2 | Repeat | 140 → 140 | 0.04 | 0.08 | 0.87 | 8.52 | 24.69 | 25.70 |
| 1024 | First | 72 → 301 | 0.06 | 7.60 | 0.53 | 15.57 | 25.34 | 27.70 |
| 1024 | Repeat | 301 → 301 | 0.06 | 0.09 | 1.54 | 9.66 | 26.34 | 28.90 |

The initial iframe has a 72 px viewport. On reveal the owner adopts
the staged list height. Dismissal retains that viewport. In a separate
trace of two matches, the parent surface committed before the resized
child frame arrived. The parent activated with that second child frame
on the next display interval. This matches Chromium's
[handling of size changes](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/third_party/blink/renderer/core/frame/remote_frame.cc#823)
and [surface activation dependencies](https://chromium.googlesource.com/chromium/src/+/ee539faa0097eef30896260458f02039b979125b/components/viz/service/surfaces/surface.h#50).

In a disposable two-match copy, mounting at 140 px and shrinking to 72 px
on dismissal reversed the delay. In five pairs, first and repeat swap end
medians were 8.85 and 16.24 ms from focus. With the original visibility
gate, changing only the hidden owner's CSS height to 140 px left the
child's innerHeight at 72 px. In a second experiment, keeping the owner
at zero opacity during preload and applying the measured height allowed
the child to reach 140 px before focus. The body remained hidden and
inert. Six pairs gave 8.71 and 8.72 ms to swap end, but 28.5 and 29.1 ms
to text. Earlier swap completion did not establish earlier presentation.
Both experiments changed only temporary benchmark copies.

#### Core Animation and the presentation deadline

On macOS, `npm run bench:browser -- --trace-render --headed` adds the
GPU event `CommitPresentedFrameToCA`. The diagnostic accepts one commit
between the start of display drawing and the end of swap whose predicted
display time matches the renderer's presentation feedback within 100 µs.
`focusToCACommit` measures the start of this commit. `commitToDisplayTarget`
is Chromium's prediction at that point, including the rest of the swap.
It must not be added to the focus-to-swap duration.

[Chromium 145.0.7632.6](https://github.com/chromium/chromium/blob/145.0.7632.6/gpu/ipc/service/image_transport_surface_overlay_mac.mm#L311-L365)
uses DisplayLink timing and a 1.5 ms safety margin. At a steady 120 Hz,
the cutoff for a target T is about T − 8.33 ms − 1.5 ms. Missing that
cutoff by a fraction of a millisecond can move the predicted display
time forward a full refresh. The target supplies the
[presentation timestamp](https://github.com/chromium/chromium/blob/145.0.7632.6/ui/accelerated_widget_mac/ca_layer_tree_coordinator.mm#L231-L251).
Blink also [rounds the web-exposed timestamp](https://github.com/chromium/chromium/blob/145.0.7632.6/third_party/blink/renderer/core/paint/timing/paint_timing.cc#L403-L428)
up to a multiple of 4 ms without cross-origin isolation.

The windowed trace before layer retention, 15 pairs per fixture,
gave these independent medians in milliseconds. Only the wait column
starts at swap end. The other columns start at focus.

| Matches | Opening | CA commit | Swap end | Wait to target | Display target | Text |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 2 | First | 15.38 | 15.92 | 9.68 | 25.58 | 27.4 |
| 2 | Repeat | 8.44 | 8.83 | 17.25 | 26.15 | 28.1 |
| 1024 | First | 15.29 | 15.73 | 9.79 | 25.34 | 28.0 |
| 1024 | Repeat | 9.35 | 9.65 | 16.56 | 26.19 | 28.2 |

In a two-match diagnostic, one repeat reached the commit at 8.33 ms
from focus and completed swap at 8.70 ms. The 17.88 ms display target
needed a commit before about 8.05 ms. The reported target was 26.21 ms and Element Timing logged 28.4 ms.
One experimental opening reached the commit at 7.07 ms, met the cutoff
for 17.34 ms and recorded text at 20.4 ms. Both examples are individual
samples, not a physical measurement of the panel.

A disposable copy applied the measured height during preload, kept the
owner at zero opacity when parked and requested a separate layer with
`will-change: transform, opacity`. It positioned the list by translation,
retaining the shadow and rounded corners. The inner body remained hidden
and inert until admission. The variant combined these changes, so the
experiment does not isolate an individual CSS property's effect.

Windowed release run with tracing off, same hardware and viewport as above.
Each fixture alternated original and experimental copies in ABBA order over
fresh documents, with 16 measured pairs per variant after four warmup
pairs per fixture. Values are nearest-rank p50 / p90 from focus to the
first text in milliseconds.

| Matches | Opening | Original | Experimental |
| ---: | --- | ---: | ---: |
| 2 | First | 27.3 / 29.7 | 28.1 / 34.8 |
| 2 | Repeat | 27.8 / 29.6 | 20.3 / 29.7 |
| 1024 | First | 26.8 / 29.4 | 27.9 / 35.5 |
| 1024 | Repeat | 28.0 / 29.0 | 27.4 / 29.8 |

The small list reopened in under 22 ms in 12/16 experimental trials
and 1/16 original trials. Neither large-list variant met that threshold.
The first-opening p90 increased for both fixtures.

#### Retaining the owner layer after first reveal

Preload still starts at 72 px. In a separate CDP LayerTree check, the
owner acquired a layer on first reveal and kept the same layer ID and
paint count of one through close, reopen and a second close with both
2 and 1024 matches. A subsequent CDP check inside the 1024-match iframe confirmed
that both the body and virtual row window kept their layer IDs through
the same sequence. Neither hint applied during preload. The following
comparisons measured the owner change alone, before inner layer retention.

The windowed release trace now includes a six-match control. All three
fixtures contain 4096 accounts. Six matches need only one page and fill
the same four visible rows plus two overscan rows as 1024 matches.
The trace reports mounted rows and icons outside the timed interval.
The following medians in milliseconds use ten pairs after two warmups.
Only the draw column starts at the beginning of Viz display drawing.

| Matches | Repeat submit | Draw to swap end | CA commit | Display target | Text |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 7.10 | 0.67 | 7.69 | 17.90 | 21.4 |
| 6 | 7.31 | 1.21 | 8.33 | 26.15 | 27.8 |
| 1024 | 7.37 | 1.12 | 8.58 | 26.25 | 27.9 |

The repeat path issued zero search, page or icon requests. The extra
fraction of a millisecond around submission and drawing moved the median
commit past the earlier display cutoff. In a separate crossover check
with ten pairs per height, forcing the two-row owner to 301 px still gave
20.4 ms to text. Clipping the 1024-match owner to 140 px gave 25.6 ms.
Changing the viewport alone did not reproduce the full difference.
In temporary copies with six repeats per setting, hiding just the icons,
hiding just the search area or clipping the scroll container gave medians
of 26.4, 26.8 and 26.4 ms versus 26.2 ms for the unchanged large list.
These small controls do not identify a single expensive widget.

The untraced windowed release comparison alternated the previous owner
styles with the new ones in ABBA order on fresh documents. Each fixture
had four warmup pairs and 16 measured first/repeat pairs per variant.
Times are nearest-rank p50 / p90 in milliseconds from focus to text.
The last column counts repeat openings under 22 ms, before and after.

| Accounts | Matches | First before | First after | Repeat before | Repeat after | Under 22 ms |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | 2 | 32.1 / 36.3 | 33.4 / 36.4 | 26.9 / 29.0 | 25.8 / 28.6 | 1 → 5 |
| 4096 | 2 | 27.6 / 29.0 | 27.4 / 29.5 | 27.0 / 29.3 | 19.1 / 28.6 | 5 → 14 |
| 4096 | 1024 | 26.9 / 30.0 | 27.6 / 29.2 | 28.2 / 29.8 | 27.8 / 29.9 | 0 → 0 |

The 4096-account two-match control ran separately. Both two-match runs
showed more early presentations with the layer. The size of the gain
varied between runs, and even the faster run still had a 28.6 ms repeat
p90. The first opening still resizes the iframe.
Element Timing reports Chromium's timestamp for the first login text.
It cannot establish the physical display time.

With both inner layers enabled, a short untraced windowed release check
used 4096 accounts and five pairs per fixture after one warmup. Median
first / repeat times were 27.4 / 18.4 ms for two matches and 27.3 / 21.4 ms
for 1024 matches. This separate run had no concurrent control and cannot
establish the size of the improvement.

#### Windowed Chromium and headless

Run `npm run bench:browser -- --compare-display` on a desktop with the
benchmark window in the foreground. This compares just the two inline
openings, with 15 measured pairs after two warmups per mode and fixture.
The modes run sequentially, alternating the starting mode across fixtures.
Both use a 1280 × 720 CSS pixel viewport at device scale factor 2.
The popup and idle controls are excluded. Timings below are median / p90
in milliseconds from focus to the first login text (Element Timing).

| Logins | Matches | Windowed first | Windowed repeat | Headless first | Headless repeat |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | 2 | 26.8 / 28.7 | 28.9 / 32.7 | 28.3 / 29.7 | 27.2 / 29.2 |
| 4096 | 2 | 27.7 / 33.4 | 27.9 / 30.2 | 28.1 / 29.5 | 27.1 / 29.6 |
| 4096 | 1024 | 27.4 / 29.5 | 28.3 / 30.1 | 28.3 / 34.1 | 27.7 / 29.8 |

On the built-in variable refresh rate display (up to 120 Hz), Chromium
145.0.7632.6 reported ANGLE Metal on Apple M4 Pro with GPU compositing
and rasterization enabled in both modes. After each render and before
fill, the fixture sampled nine consecutive requestAnimationFrame intervals
outside the timed span. The median interval was 8.3 ms in both modes.
This measures callback cadence. It cannot establish the physical refresh
time of a particular frame.

#### Parallel checks before showing the chooser

Local sample on Apple M4 Pro, macOS, headless Chromium 145.0.7632.6, warm
worker and index. Each cell gives median / p90 in milliseconds over 15
iterations after two warmups per surface.

| Logins | Matches | Focus to first publication | Focus to repeat publication | First render | Repeat render |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | 2 | 4.6 / 5.5 | 4 / 4.8 | 28.1 / 33.9 | 27.9 / 29.9 |
| 4096 | 2 | 4.6 / 5.3 | 4.2 / 4.7 | 26.4 / 34.1 | 27.9 / 29.2 |
| 4096 | 1024 | 5 / 5.8 | 3.9 / 4.4 | 27.2 / 32.1 | 28.2 / 30 |

Publication marks the worker accepting the result for display. In the
previous run, first publication took 5.5, 6.2 and 6.1 ms respectively,
and repeats took 5.2, 5.1 and 4.7 ms. Each of the 45 regular repeats
checked the revision without requesting any labels, icons or new connections.
Compare publication times separately from render times. The latter also
include Chromium's frame scheduling and presentation feedback.

With 4096 logins and two matches the five idle controls for a first
focus after 5.5 seconds measured 36 / 37 ms to render. A repeat after
5.5 seconds measured 36 / 36.9 ms. Each control reauthenticated the
request channel.

With the same vault, `--early-focus` focuses the field before the iframe
has connected. First render took 63.8 / 67.8 ms and repeat render took
27.2 / 30 ms. That first opening still waits for iframe navigation.

#### Reusing the login list within a document

This earlier run used serial checks before activation.

| Logins | Matches | First render | Second render | Second revision RPC | Second focus to publish | First fill |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | 2 | 33.7 / 35.5 | 28.3 / 34.9 | 1 / 1.1 | 5.2 / 6.2 | 5.7 / 6 |
| 4096 | 2 | 34 / 43.2 | 28.1 / 29.6 | 0.9 / 1.1 | 5.1 / 5.8 | 5.5 / 6.2 |
| 4096 | 1024 | 29 / 37.4 | 28.4 / 30.4 | 0.9 / 1 | 4.7 / 5.2 | 5.3 / 5.7 |

Across all 45 regular repeats the worker reused the observer and performed
a single revision check with zero query, label or icon requests. With 1024
matches the second publication took 4.7 / 5.2 ms, compared with 17 / 17.7 ms
when rebuilding the list. The first opening still fetched all labels in
the background, completing at 60.2 / 62.6 ms. The benchmark selects the
first row. A separate Chromium test promotes a filtered login from deep
in the list and checks the request counts after reopening.

The two-match, 4096-login idle controls measured 34.9 / 36.6 ms on reopening
after a 5.5-second delay and 37.1 / 38.2 ms on delayed first focus. Both
reauthenticated the request channel. The repeat reused the cached results.

The early-focus control measured 59.9 / 67.7 ms on first focus and
28.5 / 29.6 ms on second focus. A foreground result acquired an observer
after admission. Rendering times can vary across runs even when the number
of requests stays constant.

#### Where the time goes after reactivation

The release trace of 15 repeated openings on each fixture gave the following
independent medians in milliseconds. The starting point is the activation
mark in the retained iframe. The last column uses the first username's
Element Timing timestamp. The frame interval was 8.33 ms on this machine.

| Matches | Mark to Paint | Paint to DrawFrame | DrawFrame to swap end | Swap end to presentation feedback | Feedback to Element Timing | Mark to Element Timing |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 1.80 | 0.78 | 1.01 | 17.25 | 1.97 | 22.90 |
| 1024 | 2.36 | 0.87 | 1.30 | 17.07 | 1.94 | 23.90 |

For two matches, style updates, layout, pre-paint and painting took 0.14,
0.08, 0.08 and 0.09 ms. With 1024 matches they took 0.19, 0.10, 0.10 and
0.13 ms. The retained DOM and icons save preparation work. Activation still
makes the owner and body visible and enables the controls. The renderer
submits a frame, then waits for presentation feedback. This last interval
dominates the observed latency. These timestamps cannot establish when a
physical monitor refreshed.

Run `npm run bench:browser -- --trace-pixels` separately to check whether
the Element Timing probe changes the first captured frame. The diagnostic
uses only a disposable synthetic two-match page, reopens with Escape and
never requests fill. It compares retained text, the tagged replacement span
and a temporary CSS variant restoring the previous inner visibility gate
without the two inner layer hints. The owner parks at zero opacity in
all three variants. Controls stay inert until admission.
A blank local document decodes a bounded set of in-memory CDP frames.
The detector requires both dark text and the selected background in the
first username rectangle. It checks that the hidden control image fails
that test. Only elapsed times are reported. A screencast frame timestamp
shows when a composed image was captured. It can precede presentation
feedback, and capture itself can change scheduling.

Before owner layer retention, two runs of 15 openings per variant applied
the opacity experiment to both owner and body. Median times from focus
to the first captured frame containing text are in milliseconds.

| Run | Retained text | Tagged span | Opacity variant |
| --- | ---: | ---: | ---: |
| 1 | 13.12 | 13.28 | 13.70 |
| 2 | 15.14 | 16.29 | 17.13 |

On the same tagged trials, the median gap between the captured frame and
the Element Timing timestamp was 15.65 and 16.67 ms, respectively. The CSS
experiment did not shorten the interval.

#### Earlier measurements with one prepared page per opening

| Logins | Matches | Revision RPC | Focus to publish | First render | Second render | First fill |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | 2 | 1 / 1.2 | 6.7 / 7.2 | 34.9 / 44.1 | 34.4 / 36.1 | 5.5 / 6 |
| 4096 | 2 | 0.8 / 1 | 4.5 / 6.7 | 27.5 / 35.2 | 27.1 / 35.3 | 5.5 / 6 |
| 4096 | 1024 | 0.8 / 1.2 | 4.8 / 6.2 | 28.7 / 35.4 | 36.2 / 37.8 | 5.2 / 5.7 |

Publication marks the worker accepting the verified result for display. The
revision RPC overlaps the field check. On regular trials the first rows and
icons were ready more than 500 ms before focus because the test waits for
network idle. The hidden frame lays out the visible window and draws its
icons, while Chromium reports the text render only after activation.
With 1024 matches the frame received the first 32 labels before focus and
the final page 58.2 / 60.3 ms after focus. The second opening follows a fill
and uses a fresh query with updated MRU.

An earlier run during development measured first-render medians of 29.2,
29 and 28.9 ms, respectively. The two runs show that moving the work before
focus does not guarantee a fixed improvement in Chromium render time.

With 4096 logins and two matches, delaying first focus by 5.5 seconds gave
35.3 / 37.8 ms to first render over five trials. The worker reopened the request
channel and checked the revision without repeating the lookup or icon
request. Publication took 13 / 13.9 ms. Waiting 5.5 seconds after a fill
gave 36.1 / 41.8 ms to render with a fresh query.

With `npm run bench:browser -- --early-focus`, focus occurs in the task
that mounts the iframe. The first query followed focus in every trial and
no observer was started. Two runs gave 63.9 / 67.8 ms and 59.8 / 67.8 ms
to first render, slower than the earlier 51.7 / 67.7 ms. The first DOM
was ready at 38.5 ms in both runs, compared with 37.4 ms previously.
Most of the difference in median render time lies after DOM insertion.

#### Earlier measurements with native preconnection alone

| Logins | Matches | First query sent | First DOM ready | First render | Second render | First fill |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | 2 | 3.8 / 4.6 | 7.8 / 9.4 | 36.3 / 41.9 | 28.5 / 35.1 | 5.3 / 5.9 |
| 4096 | 2 | 3.5 / 4.5 | 8.8 / 9.9 | 35.9 / 44 | 29.2 / 36.4 | 5.5 / 6 |
| 4096 | 1024 | 3.8 / 4.8 | 18.4 / 19.3 | 35.6 / 43.7 | 36.3 / 38.3 | 5.2 / 5.7 |

The first three timings start at field focus. The worker completed pairing
status before focus on every regular trial. It shared the same connection
with both lookups and fills. In the small vault, the first DOM was ready
10.6 ms sooner than with iframe preload alone. The subsequent wait for
Chromium's text timestamp took 28 ms at the median, leaving the first
visible row at a similar time.

For 1024 matches the earlier repeat median of 29.6 ms rose to 36.3 ms.
To check the cause, two consecutive runs used the same release build,
first skipping the native preload in a disposable extension copy and then
enabling it. First renders took 44.1 / 46.8 ms and 36.9 / 44 ms respectively.
Repeat renders took 36.4 / 38.1 ms and 35.9 / 38.5 ms. Neither repeat
opened a connection. The controlled comparison did not reproduce a slowdown
from preconnecting. In a separate two-match experiment, giving the hidden
iframe a viewport before focus yielded 36 ms against 35.9 ms with the
shipping layout, so the initial layout is unchanged.

For two matches in 4096 logins, the first render after delaying focus by
5.5 seconds took 37 / 46.1 ms. After a 5.5-second delay between openings,
the next render took 35.5 / 37.8 ms. The worker established a new connection
at focus in all five trials of each control. There was no idle reconnect.

With `npm run bench:browser -- --early-focus`, the field gets focus in the
same task that inserts the iframe. Pairing status completed a median
25.1 ms after focus. The first render took 51.7 / 67.7 ms and the second
28.1 / 29.4 ms for two matches in 4096 logins. The benchmark checks for
one shared connection and verifies that the sole query starts after focus.

#### Earlier measurements with iframe preload alone

| Logins | Matches | Iframe navigation to bind | First DOM ready | First render | Second render | Second fill |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | 2 | 36.6 / 38.6 | 18.4 / 18.8 | 35.5 / 44.5 | 29.2 / 37 | 6.2 / 7.1 |
| 4096 | 2 | 38.7 / 48.3 | 16.8 / 19.5 | 36.6 / 44.8 | 27 / 29.9 | 6 / 7.1 |
| 4096 | 1024 | 42.4 / 47.1 | 20.7 / 26 | 37.9 / 45.2 | 29.6 / 38.5 | 4.4 / 6.1 |

The regular run waits for network idle on the synthetic site. The iframe
port was already bound about 530 ms before focus. Navigation to bind measures
work moved ahead of focus and is excluded from both render intervals.
The harness checks for one binding per document, one admission and lookup
per opening, and a search start at or after focus. After 5.5 seconds idle
with two matches in 4096 logins, opening took 35.3 / 37.2 ms over five trials.

Run `npm run bench:browser -- --early-focus` to focus the synthetic username
field synchronously when the temporary extension appends the iframe. This
control uses 4096 logins and two matches. Binding happened 36.6 ms after focus
at the median. The first render took 67.8 / 71.8 ms and the second took
27.9 / 36.4 ms. The speedup depends on how much preparation finishes before focus.

#### Earlier measurements with viewport reuse and mounting on focus

| Logins | Matches | First render | Second render | Second DOM ready | Second DOM to render | Second fill |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | 2 | 67.1 / 76.5 | 27 / 28.8 | 5.7 / 8.1 | 20.6 / 22 | 5.6 / 7.8 |
| 4096 | 2 | 65.4 / 85.9 | 28.6 / 35.4 | 6.8 / 7.7 | 22.3 / 28.3 | 6.1 / 7.6 |
| 4096 | 1024 | 76.6 / 86 | 35.6 / 38.3 | 16.3 / 17.1 | 18.9 / 21.7 | 5.2 / 7.1 |

The previous implementation removed the iframe from layout on close.
On reopening it started at 72 px and could shrink to 56 px before growing
to 140 px for two logins. In isolated trials, applying the height immediately
alone barely changed first text presentation. Keeping a cleared, inert
iframe in layout and avoiding intermediate heights improved repeat opens.
A newly created iframe still starts hidden. Laying it out before its first
admission increased the 512-login median to 76.3 ms in a separate experiment.
First openings remain sensitive to frame timing. There is no demonstrated
speedup for first openings. After the 5.5-second idle interval, the median
render took 36.4 ms with two matches in 4096 logins.

#### Profiling inline rendering

Run `npm run bench:browser -- --trace-render` in `apps/extension` to trace
both openings of each measured pair. Add `--headed` for a visible window
with a 1280 × 720 CSS viewport at scale factor 2. The diagnostic uses the synthetic
fixture and stops tracing before selecting a login. It keeps only numeric
timing fields and a fixed set of event names in memory. No trace file is
written. Use the normal benchmark for end-to-end comparisons because tracing
changes frame scheduling.

The test marks activation of the first preloaded list. On reopening it
marks the moment it tags the first username for Element Timing. The mark identifies the iframe's renderer process and main thread. The trace
reports the first subsequent `Paint`, the first renderer `DrawFrame` after
that and the remaining time up to the first login's Element Timing timestamp.
The diagnostic pairs the first subsequent `SwapEndToPresentationCompositorFrame`
begin and end events by renderer process and local trace ID. It matches
the preceding `SubmitCompositorFrameToPresentationCompositorFrame` by the
same ID to separate submission to Viz from swap completion. The 120 Hz
counts compare unrounded durations against 1000 / 120 ms. These events
describe scheduling. They do not uniquely associate a compositor frame
with one text node or measure physical display latency. Style, layout,
pre-paint and paint work are measured within the same interval, merging
nested events of each type. These measurements overlap the elapsed spans.

The following are independent medians in milliseconds for 15 repeat openings
per case. The observed median interval between BeginFrame events was about
8.3 ms. The intervals below include waiting for Chromium to schedule work.

| Viewport | Matches | DOM to first Paint | Paint to DrawFrame | DrawFrame to text timestamp | DOM to text timestamp |
| --- | ---: | ---: | ---: | ---: | ---: |
| Recreated layout | 2 | 9.89 | 0.38 | 22.39 | 32.3 |
| Retained layout | 2 | 0.60 | 7.63 | 14.50 | 22.1 |
| Recreated layout | 1024 | 3.85 | 0.41 | 21.31 | 22.1 |
| Retained layout | 1024 | 0.40 | 0.43 | 19.68 | 20.5 |

For two matches before the change, style updates, layout, pre-paint and
paint occupied 0.09, 0.10, 0.12 and 0.07 ms respectively. The remaining
elapsed time includes frame scheduling, compositing and timestamp reporting.
No physical display or GPU execution time is inferred from these events.

#### Earlier measurements with progressive ranked pages and background icons

| Logins | Matches | First render | Second render | Second list complete | Second fill | Popup render |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | 2 | 59.8 / 66.9 | 36.6 / 44.5 | 6.7 / 7.3 | 6.2 / 7.7 | 52 / 52 |
| 4096 | 2 | 64.9 / 77 | 36.2 / 37.9 | 6.6 / 8.8 | 6.7 / 7.8 | 48 / 56 |
| 4096 | 1024 | 67.3 / 86.5 | 37.3 / 38.7 | 66 / 68.3 | 5 / 6.1 | 56 / 64 |

List completion measures the final append to the filtered list model. It
can precede the first paint for small results. In the 4096-login vault
with two matches, the repeat list was ready in 6.6 ms and icon delivery
finished in 13 ms. After 5.5 seconds of inactivity, the median render took
37.2 ms over five trials with a fresh connection.

For 1024 matches the first 32 labels reached the DOM in 53 ms on the
first opening and 15.5 ms on the second. The full list took 98.9 ms
and 66 ms respectively. The repeat directory request took 7.9 ms and
the 32 label requests took 32.8 ms in total. Icon delivery took 21 ms
from focus. Compared with full list delivery, the repeat first paint
improved from 78.9 to 37.3 ms while the final list became available
7.5 ms later (58.5 to 66 ms). The extra directory exchange and page
validation add work. Timings are independent medians.

The benchmark waits for all pages before measuring click-to-input latency.
A separate Chromium test blocks icon capture and fills the MRU-promoted
last login from the first 32 rows while the remaining pages are pending.

#### Earlier measurements with channel reuse and full list delivery

| Logins | Matches | First render | Second render | First fill | Second fill |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | 2 | 60.8 / 77.2 | 37.1 / 38.1 | 5 / 5.5 | 6.1 / 7.4 |
| 4096 | 2 | 64.7 / 76.9 | 37 / 41.4 | 5.2 / 5.5 | 6.1 / 7.4 |
| 4096 | 1024 | 108.9 / 112.5 | 78.9 / 80.4 | 4.9 / 5.2 | 4.8 / 5.7 |

All 45 second openings completed fresh lookups with zero new connections.
With two matches in 4096 logins, the repeat query started 3.4 ms after focus
and took 1.2 ms. The list reached the DOM in 13.4 ms, down from 23.5 ms
in the previous run. Chromium took another 23.8 ms to render the first
login. With 1024 matches, the 32 sequential query calls took 32.1 ms.
These medians are independent and rendering varies with frame timing.

All five openings after 5.5 seconds of idle time needed one new connection.
Median connection time was 10.3 ms, the list reached the DOM in 23.3 ms
and the first login appeared in 43.4 ms, excluding the idle interval.

#### Earlier measurements with a new native connection per opening

| Logins | Matches | First render | Second render | First fill | Second fill |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | 2 | 65.9 / 69.1 | 45.1 / 52.8 | 5.3 / 5.7 | 7.2 / 8 |
| 4096 | 2 | 67.4 / 83.8 | 43.2 / 46.9 | 5.2 / 5.9 | 6.5 / 7.7 |
| 4096 | 1024 | 112.9 / 118.2 | 87 / 88.4 | 4.9 / 5.4 | 5.4 / 6.2 |

With two matches in 4096 logins, the first list was ready in the DOM after
52.7 ms and the second after 23.5 ms. On the second opening, connecting to
the native host took 11.1 ms, the query took 0.8 ms and Chromium reported
the first login text 17.6 ms after list insertion. These are independent
medians. Each opening used one fresh native channel and reused it for fill.
The earlier runs below did not pair first and repeat openings on fresh pages.

#### Earlier measurements with a new iframe on every opening

| Channel use | Logins | Matches | Inline render | Inline fill | Popup render | Popup fill |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Before | 512 | 2 | 79.2 / 79.9 | 13.7 / 15.1 | 56 / 64 | 2.7 / 2.9 |
| Reuse + parallel lookup | 512 | 2 | 76.9 / 80.4 | 5.2 / 6.2 | 48 / 52 | 2.7 / 2.8 |
| Before | 4096 | 2 | 79.5 / 79.9 | 13.6 / 14.5 | 56 / 56 | 2.5 / 2.7 |
| Reuse + parallel lookup | 4096 | 2 | 76.3 / 76.6 | 5.0 / 5.8 | 48 / 56 | 2.7 / 2.8 |
| Before | 4096 | 1024 | 118.7 / 127.1 | 12.7 / 13.3 | 96 / 104 | 2.9 / 3.1 |
| Reuse + parallel lookup | 4096 | 1024 | 103.5 / 111.6 | 4.4 / 4.8 | 96 / 100 | 2.8 / 3.0 |

With two matches in 4096 logins, the inline worker started the connection
3.5 ms after focus. The first query went out at 40.3 ms. The 35.1 ms handshake
includes waiting for Chrome to deliver the first native message and overlaps
iframe navigation. The list DOM was ready after 50.4 ms, down from 60.1 ms.
Time from DOM creation to the first visible login increased from 18.6 to
23.9 ms. These spans overlap and medians are independent.

Both surfaces opened one authenticated channel for search and reused it for
a prompt fill. The benchmark checks connection counts and lookup ordering.
The inline query and fill calls took 0.8 and 1.2 ms including WASM serialization,
authenticated IPC and daemon work. With 1024 matches the 32 sequential query
calls took 28 ms in total. The separate chooser channel test covers an expired
idle channel, a cancelled handshake and delayed iframe admission.

## Popup presentation

The popup presents one task at a time: unpaired browsers see the code entry,
native/locked/revoked states show the relevant retry or reconnect action, and a
ready page shows its hostname and matching accounts (username first). Save and
generation are secondary actions with a back-to-logins control. Settings holds
site suggestions and connection management; persistent banners, the connection
accordion, the always-visible page/form selectors and the three-tab bar are
removed.

Page/document failures are distinct from native connection failures. A browser
error document is refused before inspection; a failed script injection or Rust
context admission becomes a readable `PageError` retaining its original cause.
The popup shows a page-only empty state and keeps native trust/authorization.
No frame IDs, raw browser errors or irrelevant fill controls appear in that
state. Retrying rescans the current browser-observed document without replaying
fill/save. Page navigation still clears every partial result/draft immediately.

A sole form is the only automatic form selection; multiple forms expose a
chooser and disable login release until selection. An optional collapsed page
section chooser retains explicit frame selection, including the same-origin
admission check. No iframe fallback or automatic DOM write is introduced.
The TOTP option is visible only for the selected form's detected OTP field;
requesting its code still requires the explicit checkbox and fill gesture.
Chrome permissions, Rust matching/pairing, native release boundaries and secret
storage remain unchanged. Browser regressions cover this presentation alongside
complete search, capture, generation, strict document checks and inline flows.


## Local successful-fill ordering

Popup and inline lists share a Rust ranking owner. Before publishing the first
page, it orders matches by
exact URL, same origin, same registrable domain, configured equivalent domain,
then an otherwise admitted regex match. Within a quality group, the most recent
successful DOM autofill comes first. Unused ties retain native ordering. These
priorities refine matching; they do not broaden eligibility or change gesture,
frame, HTTPS or native authorization rules. Match quality is native metadata;
no shell reimplements URL/PSL rules. The strict Pre-GA protocol adds
`MatchPage.keys` and `login_page`. Rebuild and reload the native service and
extension together.

The profile-local `autofillUsage` record is a strict Rust-owned versioned JSON
snapshot. Its at-most-4096 MRU entries contain only local daemon public key,
storage/vault/item identifiers, ordered newest first. There are no timestamps,
frequency counts, URLs, titles, usernames, credentials or search-result cache.
Clock changes cannot affect order. This history is local to this Chrome profile
on this device and never enters vault items, pending changes, server sync or
`storage.sync`. Least-recent entries are evicted at the bound.

One shared adapter records only after isolated-world insertion returns success,
for password/login or OTP fills. Querying, clicking without admission, requesting
a native secret, capture/save, generation, rejected/stale DOM targets or ambiguous
injection do not record use. Password/code copies are cleared before metadata
storage I/O. A usage-write failure reports that fields were already filled and
never replays them. The inline worker reranks cached rows while the list is
inert. Rust starts with native tie order and applies the same quality and MRU
rules as a fresh query. The iframe receives only a permutation of delivery
positions. It validates that each loaded row appears exactly once. Filtering
uses that order, and the worker resolves the chosen ID independently of its
position. Visible rows do not jump under the user's pointer.

The identity Web Lock serializes both surfaces' metadata writes with explicit
Forget. Scope excludes transient native generation, so locking keeps recency;
other roots/storages/vaults cannot influence each other. Forget removes usage
before atomically replacing the browser identity. A crash during reset can leave
the prior identity without history, never re-create history for a new identity.
Late writes from an old identity are refused. Invalid/future/oversized/duplicate
history is surfaced explicitly, never replaced with empty history automatically;
Forget is the existing explicit reset action. Browser regressions cover both
surface directions, reopening, refused DOM insertion, synthetic clicks, save /
generation non-use, and reset; Rust tests cover precision, scope and retention.


## Filtering and virtual rows

A search field appears when the full matching list exceeds that surface's
viewport (five 48-pixel rows in popup, four in inline). It searches only the
public record title and public username, ignoring case and surrounding query
whitespace. `zann-ui-core::filter::TextQuery` is shared with the native list
filter; `login_list::LoginList` preserves native match-quality/MRU order and
maps filtered positions back to the original metadata. WASM exports at most 64
rows per projection. Queries and filtered results are transient and are cleared
on replacement/navigation/close, never persisted or sent to the native service.

Both surfaces use one DOM component and stylesheet. A virtual spacer retains
scroll position while only the viewport plus two overscan rows per side are
mounted: at most nine popup rows or eight inline rows. Fixed row height is
owned by the component and bound to CSS. Filtering resets selection and scroll,
shows a result count/empty state, and invalidates detached row handlers.
Incoming pages extend the active filter in rank order, preserving
selection and scroll. An ellipsis identifies provisional counts until all
labels arrive. Only the visible rows receive icon updates.

Arrow keys, Page Up/Down and Home/End navigate the filtered list; Enter selects
its active item. Text-caret Home/End remain native when editing a nonempty
query, and IME composition cannot trigger fill. Combobox/listbox semantics use
active-descendant, selected position and total-set size for virtual rows. A
short popup list remains keyboard-focusable without a search field. Native
button Enter keeps its existing trusted-click path. Selection only sends the
chosen original item ID through the existing authorized fill flow; empty
results, synthetic clicks and stale row handlers cannot release a credential.
The inline document/ancestor/gesture checks and secret-delivery route are unchanged.

The real Chromium fixture can create 1024 matching logins. Regressions verify
bounded DOM after deep scrolling, username/title filtering, no-result Enter,
keyboard selection beyond the initial window, correct insertion in both
surfaces and no usage update from filtering. Pure presentation tests also cover
8192 entries, Unicode/case handling, stable ordering and invalid window/query
bounds. The existing fill/save/generate/OTP/document/pairing regressions remain.

## Passkey provider admission (#293)

The minimum supported Chromium version is 111 (packaged MAIN-world registrations).
On an individually enabled HTTPS host, Zann now handles WebAuthn `publicKey`
`navigator.credentials.create/get` requests. Settings names both login suggestions
and passkeys before the user grants the host. The two packaged document-start
scripts run in MAIN and ISOLATED worlds; neither is web accessible. Existing
loaded top documents can be activated from Settings; reload to install the
provider before a website captures `navigator.credentials` or in existing frames.

The page bridge carries only bounded WebAuthn options, cancellation and the
standard public credential response. It carries no native packet, seed, pin,
chooser metadata, native selection or private signing key. The worker derives
origins and document identities from `runtime.Port.sender` and `webNavigation`,
checks every ancestor, and passes observed URLs to `zann-browser`'s Rust admission.
All origins must be HTTPS and same-origin, including intermediate ancestors;
no page-provided origin or Permissions Policy claim is admitted. RP admission
uses the existing canonical `zann-autofill::RpId`/PSL policy.

Each request opens a separate extension-only confirmation window, outside the
page's framing/CSS boundary. It displays the admitted RP and registration account
or a bounded account chooser. Only a trusted click consumes the native-issued,
30-second, single-use ticket. A synthetic click, page `gesture` flag, unlocked
vault or previous confirmation cannot authorize another operation. Navigation,
port/window closure and abort invalidate the transient browser operation. Host
permission removal also refuses confirmation. Nothing is persisted to browser
storage beyond the existing pairing and successful-login usage records.

Current support is ES256, discoverable credentials, `none` attestation, an empty
extension-results object and explicit interactive ceremonies. The provider does
not claim user verification: preferred/discouraged verification runs with UV=0;
required verification refuses. Silent/conditional mediation, nonempty WebAuthn
extensions, cross-platform authenticator attachment and direct/enterprise
attestation refuse. There is no automatic provider switch or retry after dispatch.
Non-`publicKey` calls retain their original browser behavior. The returned public
credential implements the standard byte properties, `toJSON`, attestation
transport/authenticator-data/public-key getters and assertion signature/userHandle.

### Proxy evaluation

Evaluated against the [Chrome webAuthenticationProxy API](https://developer.chrome.com/docs/extensions/reference/api/webAuthenticationProxy)
on 2026-11-16: attach is exclusive per profile, suspends normal WebAuthn handling,
and its create/get events expose request ID/options without a tab/frame/document
identity. Guessing the active tab cannot authenticate a requesting frame.
Therefore Zann uses the document-bound shim and never attaches the global proxy.
Browser-native WebAuthn remains available on hosts where Zann is not enabled.
On an enabled document, public-key requests belong to Zann until the site is
disabled and reloaded. The cost is explicit: early API capture or a colliding
provider shim can prevent interception; no hidden fallback claims coexistence.
The service worker registers listeners synchronously, holds only transient
bounded sessions, and loses in-flight tickets on restart instead of replaying.
