# Configuration Reference

This document is the detailed reference for everything configurable in Reliability AI
Checker: the policy schema, every detection category and rule, action semantics, and the
full API surface. For a quick start and feature overview, see [README.md](README.md).

## How policy works

All configuration lives in a single JSON document, persisted to `data/policy.json`
(created with defaults on first run, gitignored since it's runtime state). It has four
top-level sections:

```json
{
  "global": { ... },
  "categories": { "<category_id>": { ... }, ... },
  "allowlist": ["...", "..."],
  "custom_rules": [ { ... }, ... ]
}
```

Every request to `/api/chat` or `/api/scan` reads this policy fresh
(`engine/config.py:load_policy`), so changes made in the Configuration tab take effect on
the very next message — no restart needed. Editing the file directly also works, but the
Configuration tab is the supported path since it validates values against the allowed
enums before saving.

## Global policy fields

| Field | Type | Default | Effect |
|---|---|---|---|
| `block_on_critical` | bool | `true` | If **any** finding has severity `critical` (and its own action isn't `allow`), the whole message is blocked — regardless of what that category's own configured action is. This is a safety-net on top of per-category actions: even if you set a critical category to `mask`, a critical *severity* finding still blocks unless you also lower its severity or turn this off. |
| `require_preview` | bool | `false` | When on, a non-blocked message isn't sent to the LLM immediately. `/api/chat` instead returns `needs_confirmation: true` with the sanitized preview; the UI shows Send/Cancel buttons. Sending resubmits with `confirmed: true`, which is the only thing that bypasses the gate. |
| `tokenize_round_trip` | bool | `true` | If any finding used the `tokenize` action, the placeholder tokens (e.g. `⟦PII_CONTACT_1⟧`) that the LLM's reply echoes back are swapped back to the original values before the reply is shown to you. The LLM itself never receives the original value — only the placeholder. |
| `audit_logging` | bool | `true` | Whether requests write a row to the audit log (`engine/audit.py`). Blocked messages log with `preview: "[blocked before send]"`; everything else logs a short masked preview, never the raw sensitive text. |
| `use_mock_llm` | bool | `true` | Forces the built-in offline `MockLLMClient` even if `ANTHROPIC_API_KEY` is set. This is the reason the app works out of the box with no external calls. Turn off to use a real Claude model (see README's Quick Start). |

## Categories

Every category has this shape in `policy.categories.<id>`:

```json
{ "enabled": true, "action": "mask", "severity": "medium", "sensitivity": "balanced" }
```

- **enabled** — if `false`, none of the category's rules run at all.
- **action** — what happens to a match: `mask` / `redact` / `tokenize` / `block` / `warn` / `allow` (see [Actions](#actions) below).
- **severity** — the severity assigned to matches in this category (used for audit/UI badges and for the `block_on_critical` gate).
- **sensitivity** — `strict` / `balanced` / `lenient`, controls which of the category's rules are active based on each rule's own confidence tier:

| Sensitivity | Active rule confidence |
|---|---|
| `strict` | high, medium, low (everything) |
| `balanced` (default) | high, medium |
| `lenient` | high only |

A rule's `confidence` is fixed in code (not configurable per-rule) — it reflects how
precise that specific pattern is. Sensitivity is the per-category dial for trading recall
against false positives.

### Category reference

| ID | Label | Default action | Default severity | Rules |
|---|---|---|---|---|
| `pii_contact` | PII — Contact Info | `mask` | medium | email (high), phone — US 3-3-4 (high), phone — international `+` prefix (high), phone — contextual/no separators (medium), street address (medium), date of birth (high) |
| `pii_identity` | PII — Identity | `warn` | low | full name heuristic near "my name is / I am / I'm / this is" (low) |
| `government_id` | Government / National IDs | `tokenize` | critical | US SSN (high), US passport — contextual (medium), US driver's license — contextual (medium), India Aadhaar — **Verhoeff checksum validated** (high), India PAN (high), US EIN/Tax ID (low) |
| `financial` | Financial Data | `mask` | critical | credit card — **Luhn validated** (high), IBAN — **mod-97 checksum validated** (high), bank account number — contextual (high), US routing number — **ABA checksum validated** (high), SWIFT/BIC — contextual (high), CVV — contextual (medium), Bitcoin address (medium), Ethereum address (high) |
| `credentials_secrets` | Credentials & Secrets | `block` | critical | AWS access key (high), AWS secret key — contextual (high), GCP API key (high), Azure key — contextual (medium), GitHub token (high), Slack token (high), Stripe key (high), generic API key — contextual (medium), Bearer token (medium), JWT (high), PEM private key block (high), password — contextual (medium), DB connection string with embedded credentials (high) |
| `secret_entropy` | Unknown High-Entropy Secrets | `warn` | medium | Shannon-entropy catch-all for tokens that don't match any named format above (low confidence — **disabled by default**, and only runs at `strict` sensitivity even when enabled, since it's the highest-false-positive rule in the registry) |
| `health` | Health Information (PHI) | `redact` | high | medical record number — contextual (high), insurance/member ID — contextual (medium), condition/diagnosis keyword list (medium — diabetes, HIV, anxiety disorder, schizophrenia, bipolar disorder, pregnant/pregnancy, epilepsy, chemotherapy, psychiatric, substance abuse), AIDS — case-sensitive acronym (medium), cancer — contextual (medium), depression — contextual (medium) |
| `corporate_confidential` | Corporate / Confidential | `warn` | high | confidentiality marker keyword list: "confidential", "internal use only", "do not distribute", "proprietary and confidential", "strictly private" (high) |
| `network_infra` | Network / Infrastructure | `warn` | low | IPv4 — private/RFC1918 (high), IPv4 — public (high), IPv6 (medium), MAC address (high) |
| `custom` | Custom Rules | `warn` | medium | empty by default — populated by entries in `policy.custom_rules` that don't specify a different target category |

### Validators (checksum/format rigor, not just regex)

A handful of rules don't just pattern-match — they run a real algorithm against the
candidate to cut false positives dramatically:

- **Luhn checksum** (`credit_card`) — the same check-digit algorithm card issuers use, so a random 16-digit number won't trigger this rule; it needs to actually be a structurally valid card number.
- **IBAN mod-97** (`iban`) — the ISO 7064 checksum used to validate IBANs.
- **US ABA routing checksum** (`routing_number`) — the weighted checksum banks use for routing numbers.
- **Verhoeff algorithm** (`aadhaar`) — the check-digit scheme India's Aadhaar numbers actually use.
- **Shannon entropy** (`secret_entropy`) — not a checksum, but a statistical heuristic: computes bits of entropy per character over 20–64 char alphanumeric/symbol tokens and flags ones that look random rather than like ordinary text.
- **RFC1918 range check** (`ipv4_private` / `ipv4_public`) — splits IPv4 matches into private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`) vs. everything else, as two separate findings.

## Actions

| Action | Behavior |
|---|---|
| `mask` | Format-preserving partial obfuscation. Email → `j***@example.com`. Credit card → `•••• •••• •••• 1234` (last 4 digits kept). Phone → last 4 digits kept, rest starred. Anything else → first/last character kept, middle starred (or fully starred if ≤4 chars). |
| `redact` | Full replacement with `[REDACTED:<CATEGORY LABEL>]`. |
| `tokenize` | Replaced with a reversible placeholder like `⟦FINANCIAL_1⟧` (counter per category, per request). The mapping is held only in memory for that single request — never persisted to disk or the audit log. If `tokenize_round_trip` is on and the LLM's reply contains the placeholder, it's swapped back to the real value before you see the reply. |
| `block` | The message is **not sent to the LLM at all**. The API returns `blocked: true` with the category/rule/severity that caused it; the chat UI shows a red system message. An audit row is still written (`overall_action: "blocked"`, preview `"[blocked before send]"`). |
| `warn` | Sent to the LLM unchanged. The finding is still surfaced in the UI (badges) and audit log — visibility without altering the message. |
| `allow` | The category is effectively a no-op — matches are found by the scanner but treated as if nothing happened (no mask, no block, not counted toward `block_on_critical`... note: `allow` still shows up in the `findings` list from `/api/scan`/`/api/chat`, but contributes nothing to `applied` or blocking logic). |

Note the interaction with `global.block_on_critical`: it overrides a category's own action
when severity is `critical`, even `allow`-configured critical findings won't be
force-blocked (severity check excludes `action != "allow"`) — but `mask`/`redact`/etc. on a
critical-severity category will still block unless you also drop that category's severity
below critical.

## Custom Rules

Added via the Configuration tab, stored as entries in `policy.custom_rules`:

```json
{
  "id": "a1b2c3d4",
  "name": "Project Falcon codename",
  "type": "keyword",
  "pattern": "Project Falcon",
  "category": "corporate_confidential",
  "action": "redact",
  "severity": "high"
}
```

- `type: "keyword"` — matched as a whole-word/phrase, case-insensitive.
- `type: "regex"` — the `pattern` is compiled directly as a Python regex (case-insensitive). Invalid regex is silently skipped rather than erroring the whole scan.
- `category` — which existing category this rule's match is attributed to (for enable/disable and severity/action inheritance purposes — a custom rule targeting a *disabled* category won't fire). Defaults to `custom` if omitted or invalid.
- `action` / `severity` on the custom rule itself take precedence over the target category's defaults for that specific match.

## Allowlist

A flat list of strings in `policy.allowlist`. Each entry is checked against every
candidate match two ways: exact string match (after trimming), or as a regex
(`re.fullmatch`, case-insensitive) — so both `test@example.com` and a pattern like
`.*@internal-test\.dev` work as entries. A match against the allowlist is dropped before
any action is applied.

## Audit Log

SQLite (`data/audit.db`, gitignored), one row per non-preview `/api/chat` call (when
`audit_logging` is on). Schema (`engine/audit.py`):

| Column | Contents |
|---|---|
| `ts` | UTC ISO timestamp |
| `source` | currently always `"chat"` (`/api/scan` never logs — it's the no-history test console) |
| `overall_action` | `blocked` / `sanitized` (a mask/redact/tokenize action fired) / `flagged` (only `warn` actions fired) / `allowed` (nothing fired) |
| `categories_json` | list of `{category_label, rule_label, severity, action}` — **no raw matched text** |
| `preview` | first ~120 chars of the *sanitized* display text, or `"[blocked before send]"` |

## API Reference

| Method & Path | Body | Response |
|---|---|---|
| `GET /` | — | The single-page UI shell |
| `GET /api/meta` | — | `{categories, actions, severities, sensitivities, llm: {mode, model \| reason}}` — static metadata + current LLM mode, used to populate the Configuration dropdowns and the status pill |
| `GET /api/config` | — | The full current policy |
| `POST /api/config` | Partial policy (`global`/`categories`/`allowlist`/`custom_rules`, any subset) | The full policy after merging and saving |
| `POST /api/config/reset` | — | The full policy reset to code defaults (also clears `custom_rules` and `allowlist`) |
| `POST /api/scan` | `{"text": "..."}` | `{blocked, block_reasons, sanitized_preview, findings}` — detection only, **no LLM call, no audit log entry, no chat history** |
| `POST /api/chat` | `{"message": "...", "confirmed": false}` | See below |
| `GET /api/audit?category=&action=&limit=` | — | `{events: [...], category_counts: {...}}` |
| `POST /api/audit/clear` | — | `{ok: true}` — deletes all audit rows |

### `/api/chat` response shapes

- **Blocked**: `{"blocked": true, "block_reasons": [...], "findings": [...]}`
- **Needs confirmation** (`require_preview` on, first call without `confirmed`): `{"needs_confirmation": true, "sanitized_preview", "display_text", "findings", "applied"}`
- **Normal**: `{"blocked": false, "reply", "display_text", "sanitized_preview", "findings", "applied", "is_mock"}`

To actually send after a confirmation gate, resend the **original** message text with
`confirmed: true` — the server re-scans and re-sanitizes rather than trusting a
client-supplied sanitized version.

### `findings[]` item shape

```json
{
  "category_id": "financial",
  "category_label": "Financial Data",
  "rule_id": "credit_card",
  "rule_label": "Credit card number",
  "start": 12,
  "end": 31,
  "confidence": "high",
  "severity": "critical",
  "action": "mask",
  "preview": "41…11"
}
```

`preview` is a 2-char-prefix/2-char-suffix masked hint (`_short_preview` in
`engine/scanner.py`) — the raw matched text is never included in any API response or log,
only used transiently server-side to compute the sanitized output.

## Known precision/recall tradeoffs

- A bare number with no format signal and no nearby context word (no `+` prefix, no
  "phone"/"account"/"routing" nearby) is not flagged — e.g. a stray 10-digit number in
  running prose. This avoids flagging every numeric ID, order number, etc. as PII. Turn on
  `secret_entropy` at `strict` sensitivity, or add a custom rule, if you need broader
  catch-all coverage for your specific data.
- `pii_identity` (name detection) is a narrow heuristic (`my name is X`, `I'm X`, etc.) and
  defaults to `warn`, not `mask` — free-text name detection without that kind of anchor is
  prone to false positives on ordinary capitalized phrases.
- A category's `sensitivity` setting silently gates out rules below its confidence floor
  (see the table under [Categories](#categories)) — a rule with `confidence="low"` never
  fires at the default `balanced` sensitivity, only at `strict`. This is by design, but if
  a rule you expect to fire doesn't seem to be matching, check its confidence tier against
  the category's sensitivity before assuming the pattern itself is wrong.
- Some plain-English medical terms are also common non-medical words (`AIDS` vs. "hearing
  aids", `cancer` vs. the zodiac sign, `depression` vs. an economic downturn). Rather than
  flag every occurrence and generate constant false positives, `aids_acronym` only matches
  the capitalized acronym, and `cancer_contextual`/`depression_contextual` require a nearby
  clinical cue ("diagnosed with", "battling", "have/has/had", etc.) — see
  `engine/detectors.py` for the exact patterns. This still lets the ordinary phrasing "I
  have cancer" or "she has depression" through cleanly, at the cost of a rare false
  positive on constructions like "I have Cancer as my zodiac sign" (which grammatically
  matches "have" + "cancer" even though it isn't medical). Unqualified "the economy is in
  a depression" or "hearing aids" correctly stay unflagged either way.
