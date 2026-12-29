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

A login can have up to 16 websites sharing one username, password and TOTP.
In the Apple or COSMIC editor, use **Add website**, enter a complete HTTPS URL
and choose a rule for that row. For SSO, use **This host only** on the identity
provider and **Never fill** on portals that redirect there. Those links remain
visible in the item. Local search matches unmasked website hosts and returns
the URL field label. It excludes paths, queries and patterns.

Each website uses a typed URL field and its own text-kind rule in the encrypted
field map. The first pair is `url` and optional `match_rules`. Subsequent pairs
are `autofill_url_2` and `autofill_rules_2` through `autofill_url_16` and
`autofill_rules_16`. The two numbered prefixes are reserved. Pairs are contiguous
and deleting a row moves each remaining URL together with its rule and metadata.
Custom URL fields grant no permission. Each rule contains one strict JSON object.

| Mode | Object | Meaning |
|---|---|---|
| Host (default) | `{"mode":"host"}` | Same canonical scheme, host and effective port |
| Domain | `{"mode":"registrable-domain"}` | Same registrable domain, including PRIVATE PSL boundaries; reviewed equivalent groups also apply |
| Exact | `{"mode":"exact"}` | Same canonical URL including path/query, excluding fragment |
| Regex | `{"mode":"regex","pattern":"https://example\\.com/login"}` | Full canonical URL must match the bounded Rust regex |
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
or out-of-range slots fail closed for the whole login. A login without a
website is ineligible.

An explicitly listed origin (scheme, host and effective port) takes precedence
over rules from other origins. **Never fill** blocks that entire origin, even
if another row would admit it. Otherwise any matching rule for the explicit
origin can admit it. For unlisted origins, domain and regex rules can apply.
The browser receives one result per login, with the best admitted match's
quality and saved host. Ties follow saved order. Fill checks the current
payload again. The vault list uses the first website for the item icon.

`LoginMatcher` is compiled once per candidate. Input URLs are limited to 8192
bytes; rules to 4096 bytes; regex source to 2048 bytes; regex compilation and
DFA cache each to 256 KiB. Matching is a bounded per-item operation, not a
vault scan API. The daemon separately bounds each indexed query to 32 candidates.

`authorize_fill` requires an explicit user gesture, HTTPS, same-origin top
and frame URLs, and a matching item. The adapter must obtain those URLs from
browser/OS APIs. The daemon authenticates the paired caller and binds each signed
sequence to its context/item. The gesture assertion comes from the privileged
browser popup; an enum value or a page message is not proof of user action. Cross-origin frames are denied
even when both frames match the same registrable domain.

The PSL source, license, update process and intentionally empty initial
equivalence dataset are documented [next to the data](../crates/zann-autofill/data/README.md).
[Account-private site icons](chromium-extension.md) decorate already admitted matches by saved host. Icons do not participate in matching or trust decisions.
