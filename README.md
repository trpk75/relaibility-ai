# Reliability AI Checker

A chat interface that sits in front of an LLM and inspects every outgoing prompt for
secure/confidential data — PII, credentials, financial data, health data, corporate
secrets, and more — then masks, redacts, tokenizes, blocks, or flags it according to a
fully configurable policy **before it ever reaches the model**.

> **Full configuration reference:** every category, rule, action, and API endpoint is
> documented in detail in [CONFIGURATION.md](CONFIGURATION.md).

## Features

- **Detection engine** — 10 configurable categories, 40+ rules, mixing regex with real
  validators (Luhn checksum for credit cards, IBAN mod-97, US ABA routing checksum,
  Aadhaar Verhoeff checksum, RFC1918 private/public IP classification) plus a
  Shannon-entropy catch-all for unknown secret formats.
- **Configurable actions per category** — `mask` (format-preserving), `redact`,
  `tokenize` (reversible placeholder with round-trip de-tokenization of the LLM's reply),
  `block` (never sent), `warn` (flagged only), or `allow`.
- **Chat interface** — send a prompt, see exactly what was detected and what was actually
  forwarded to the model, with a live per-session detection counter. Assistant replies are
  rendered as formatted markdown (bold, lists, headings, code blocks), not raw text.
- **Require preview before send** — an optional gate: sanitize and show what would be sent
  first, then explicitly confirm or cancel, instead of sending automatically.
- **Configuration UI** — toggle categories, change actions/severity/sensitivity, add
  custom keyword/regex rules, manage an allowlist, and flip global policy switches
  (block-on-critical, preview-before-send, tokenize round-trip, audit logging, force
  mock LLM).
- **Audit log** — every request logs categories/action/severity and a short masked
  preview to SQLite. **Raw sensitive values are never stored.**
- **Test console** — scan sample text for detections without touching the chat history
  or the LLM, for tuning rules.
- **Works offline out of the box** — no `ANTHROPIC_API_KEY` needed; falls back to a
  deterministic mock LLM. Set the env var (and turn off "force mock" in Configuration)
  to route sanitized prompts to a live Claude model.

## Detection Coverage

| Category | Examples |
|---|---|
| PII — Contact Info | email, phone, street address, date of birth |
| PII — Identity | heuristic full-name detection (low confidence, `warn` by default) |
| Government / National IDs | US SSN, passport, driver's license, India Aadhaar (checksum-validated), India PAN, EIN |
| Financial Data | credit card (Luhn-validated), IBAN (checksum-validated), US routing number (ABA-validated), SWIFT/BIC, CVV, BTC/ETH wallet addresses |
| Credentials & Secrets | AWS/GCP/Azure keys, GitHub/Slack/Stripe tokens, generic API keys, Bearer tokens, JWTs, PEM private keys, passwords, DB connection strings |
| Unknown High-Entropy Secrets | catch-all for unrecognized key formats (Shannon entropy heuristic, opt-in) |
| Health Information (PHI) | medical record numbers, insurance/member IDs, condition keywords |
| Corporate / Confidential | confidentiality markers, custom codename keyword lists |
| Network / Infrastructure | public & private IPv4/IPv6, MAC addresses |
| Custom Rules | user-defined keyword or regex rules from the Configuration tab |

## Quick Start

### Windows
```
start.bat
```

### Linux / macOS
```bash
chmod +x start.sh
./start.sh
```

### Manual
```bash
pip install -r requirements.txt
python app.py
```

Open **http://localhost:7000** in your browser.

To use a live Claude model instead of the built-in mock LLM, create a `.env` file next to
`app.py` (gitignored — never commit real keys):
```
ANTHROPIC_API_KEY=sk-ant-...
```
It's loaded automatically on startup via `python-dotenv`. Then uncheck "Force mock LLM" in
the Configuration tab (or set `global.use_mock_llm: false` via `POST /api/config`).

## Architecture

```
Prompt → Scanner (rule registry) → Findings → Sanitizer (policy actions)
       → [blocked: stop here]
       → [require_preview on: pause for Send/Cancel confirmation]
       → sanitized text → LLM client → reply → de-tokenize → Chat UI (markdown rendered)
                                                    ↓
                                            Audit log (SQLite)
```

- `engine/detectors.py` — category & rule registry, regex patterns, checksum/entropy validators.
- `engine/scanner.py` — runs enabled rules (respecting per-category sensitivity) over text, resolves overlaps, applies the allowlist.
- `engine/sanitizer.py` — applies mask/redact/tokenize/block per finding; produces the text actually sent to the LLM.
- `engine/config.py` — policy load/save/defaults, persisted to `data/policy.json`.
- `engine/llm.py` — `AnthropicLLMClient` (real) / `MockLLMClient` (offline), auto-selected.
- `engine/audit.py` — SQLite-backed audit log (`data/audit.db`).
- `app.py` — Flask routes (`/api/chat`, `/api/config`, `/api/scan`, `/api/audit`).
- `templates/` + `static/` — single-page UI (Chat / Configuration / Audit Log / Test Console tabs); `static/js/main.js` also contains a small dependency-free markdown renderer used for assistant replies.

See [CONFIGURATION.md](CONFIGURATION.md) for the full policy schema, every category/rule/action, and the complete API reference.
