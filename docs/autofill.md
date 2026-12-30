---
title: Autofill matching
description: URL matching policy shared by native clients and browser autofill.
---

# Autofill matching (#198)

`zann-autofill` implements phases 0–1 of the direction proposed in
[ADR 0007](adr/0007-browser-integration.md). The daemon, pairing protocol,
and native host are implemented by [the local IPC service](browser-ipc.md) (#199);
the Chromium extension is implemented by [#25](chromium-extension.md). Matching
does not grant authority to release any secret.

A login has no website count limit. All fields together must fit the
256 KiB item payload. Only regular expressions have a separate resource
budget. Host, exact URL, domain, SSO and Never rules do not spend it.

In Apple or COSMIC, use **Add website** for the identity provider and choose
**This host only**. Use **Add SSO portal** for a site that redirects there.
Only the provider needs an entry for filling. Adding portals lets you find them in
the vault and explicitly exclude them from broader rules.

Password rules, SSO and disabled autofill have distinct labels in the card.
An existing **Never fill** rule does not imply SSO.
The [Chromium popup](chromium-extension.md#link-a-website) can also add sites.
Local search matches unmasked website hosts and returns the URL field label.
It excludes paths, queries and patterns.

Each website uses a typed URL field and its own text-kind rule in the encrypted
field map. The first pair is `url` and optional `match_rules`. Subsequent pairs
are `autofill_url_N` and `autofill_rules_N` for N starting at 2.
The two numbered prefixes are reserved. Pairs are contiguous
and deleting a row moves each remaining URL together with its rule and metadata.
Custom URL fields grant no permission. Each rule contains one strict JSON object.

| Mode | Object | Meaning |
|---|---|---|
| Host (default) | `{"mode":"host"}` | Same canonical scheme, host and effective port |
| Domain | `{"mode":"registrable-domain"}` | Same registrable domain, including PRIVATE PSL boundaries; reviewed equivalent groups also apply |
| Exact | `{"mode":"exact"}` | Same canonical URL including path/query, excluding fragment |
| Regex | `{"mode":"regex","pattern":"https://example\\.com/login"}` | Full canonical URL must match the bounded Rust regex |
| SSO | `{"mode":"sso"}` | Portal using a separate sign-in provider. Block fill for this origin |
| Never | `{"mode":"never"}` | Never a matching autofill candidate |

All modes retain scheme and effective-port equality with the saved URL. The
domain mode does not collapse `alice.github.io` with `bob.github.io`, or
`alice.co.uk` with `bob.co.uk`. IPs and `localhost` match only their own
origin; bare public suffixes never match in domain mode. IDNA/punycode is
canonicalized by the URL parser; visually similar different domains remain
different. Ambiguous separators, credentials, control characters, trailing
DNS dots and non-HTTP(S) URLs are rejected. HTTP URLs may be compared, but
fill admission requires HTTPS. No insecure-fill exception is implemented.

Only the first URL may omit its rule, which means host mode. Additional
websites require explicit rules. Missing pairs, malformed URLs, invalid rules
or an exceeded regex budget fail closed for the whole login. A login without a
website is ineligible.

An explicitly listed origin (scheme, host and effective port) takes precedence
over rules from other origins. **SSO** or **Never fill** blocks that entire origin, even
if another row would admit it. Otherwise any matching rule for the explicit
origin can admit it. For unlisted origins, domain and regex rules can apply.
The browser receives one result per login, with the best admitted match's
quality and saved host. Ties follow saved order. Fill checks the current
payload again. The vault list uses the first website for the automatic site
icon. Choosing a custom item icon overrides it without changing website rules.

## Matching cost

All browser connections to the same unlocked `LocalVault` share one
in-memory reverse index for the selected storage and vault. Unlock or
selection starts one worker as soon as the vault and account key are
available. Unlock returns without waiting for the initial scan. The worker
reads up to 32 active logins per page and releases the key between pages.
It stays alive to apply changes even when no browser is connected.

Lock or a selection change cancels the worker, including any pending SQLite
or OS notification wait. The worker checks its generation before taking a
key and between logins. Invalidation drains the active page before clearing
the index. The new selection gets its own worker.

The index maps process-private hashes of exact URLs, origins and
registrable domains (including reviewed equivalents) to ordered item IDs.
A separate set covers all logins with regex rules. Lookup merges these
sources in ID order and removes duplicates. A bucket collision can only
add a candidate. The matcher checks the actual URL and all vetoes.

SQLite triggers record changed login IDs in the same transaction as local
edits or sync. Each vault retains its latest 8192 events, with a random
epoch and a sequence number. The journal contains no website, rule or
credential. Each reader tracks its own position. One page processes up to
32 events, fetching the current rows for distinct changed IDs in one
batch and removing inactive IDs. The reader advances only after applying
the whole batch. The worker drains a backlog before publishing results.
A gap beyond retention, a new epoch or a change to the vault key envelope
or wrapping policy requires a fresh build.

Each process watches the database and WAL with OS notifications (kqueue
on Apple, inotify on Linux and Android, directory notifications on Windows).
While idle the worker waits without a timer, database connection, cache
guard or account key. A write, checkpoint, directory change or queue
overflow wakes the worker. It verifies the pinned file, logical database
identity, vault key revision and journal. A notification can precede commit,
so after arming the new watch the worker acquires and releases a SQLite
writer reservation before taking its snapshot. Further events during a
build or refresh trigger another check before publication.

A warm lookup checks the pending kernel signal under the same lock used to
publish the index, then matches and paginates in memory. If a query observes
a change before the worker wakes, it signals the worker. Queries wait for a
complete current index, including on initial unlock. They issue no SQL and
open no payloads. Errors prevent delivery of stale or partial results.
The database requires a local filesystem supporting OS notifications and
SQLite WAL locking.

The index grows with searchable logins and website associations. Each entry
holds matching data (including URL paths and queries), a ciphertext digest,
the title and at most 256 bytes of unmasked text username. Title and username
buffers are zeroized on drop. No password, OTP seed, full payload or key is
retained. Session changes clear the projection. Title-only changes update the
projection without decrypting the payload. A separate 32 MiB LRU budget
charges both engine allowances per regex. Evicted engines recompile from
validated website rules in memory. A missing primary website is ineligible.
Malformed rules fail the request.

Every fill selects the active login by ID in a fresh SQLite snapshot,
authenticates the live payload and repeats admission for the actual frame.
It can reuse a compiled matcher only if the live ciphertext digest agrees.

To measure local unlock and search in release mode, run
`cargo test --release --locked -p zann-client-sqlite --features local-vault --test browser_login_perf -- --ignored --nocapture`.
The fixture uses 512 and 4096 encrypted host logins with distinct origins.
For each size it measures 14 password unlocks in seven pairs. Each pair
measures the first search immediately after one unlock and 500 ms after
the other. It also measures the next hit, a miss and the first search
immediately after one edit, followed by a live fill of the edited login.
For a second edit, the test observes publication of the next journal
revision without querying the index or waking the worker. It reports both
the wait from return of `item_update` and the subsequent lookup time.
The worker can already have started processing before the edit returns.

For comparable repeat timings the test completes a search, then runs
seven bursts of 64 single-page hits with 500 ms of idle time before
each burst. It reports the first hit after idle, the second hit and the
median of the final 32 hits across bursts as separate measurements.

In seven additional runs the test waits for the initial publication
without issuing queries. It measures the interval from unlock return to
index completion, total time from password submission to readiness and
the first query on the ready index. Each median is computed independently.
Timings include pagination and any SQLite work required by the operation. Search timings exclude unlock,
the deliberate delay, the edit, daemon IPC and rendering.

Hash sets index exact URLs, host permissions, restricted origins and vetoes.
Vetoes take precedence over all other matches. A hash map indexes domain
rules and reviewed equivalents by scheme, registrable domain and effective
port. Only regex rules require a scan during lookup. Saved order breaks
ties between equally ranked domain and regex matches.

URLs are limited to 8192 bytes, rule fields to 4096 bytes and each regex
source to 2048 bytes with a nesting limit of 32. Before compilation,
`zann_autofill::check_regex_budget` charges each regex its full 256 KiB
compiled-size allowance and 256 KiB DFA cache allowance. Each budget is
4 MiB per login, preserving the previous worst-case allowance of 16 regex
rules even for short patterns. These are engine limits, not a measurement
of process memory. Editing an existing pattern uses its original allowance.

`authorize_fill` requires an explicit user gesture, HTTPS, same-origin top
and frame URLs, and a matching item. The adapter must obtain those URLs from
browser/OS APIs. The daemon authenticates the paired caller and binds each signed
sequence to its context/item. The gesture assertion comes from the privileged
browser popup; an enum value or a page message is not proof of user action. Cross-origin frames are denied
even when both frames match the same registrable domain.

The PSL source, license, update process and intentionally empty initial
equivalence dataset are documented [next to the data](../crates/zann-autofill/data/README.md).
[Account-private site icons](chromium-extension.md) decorate already admitted matches by saved host. Icons do not participate in matching or trust decisions.
