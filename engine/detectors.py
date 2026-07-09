"""
Rule registry for the reliability engine.

A Category groups related Rules. Each Rule is either:
  - "regex"   : a compiled pattern, optionally validated by a checksum/heuristic function
  - "keyword" : a flat word/phrase list matched as whole words
  - "entropy" : a special catch-all that scans token-like substrings for high Shannon entropy

Rules carry a `confidence` tag (high/medium/low) used by each category's configurable
"sensitivity" level (strict/balanced/lenient) to decide which rules are active.
"""
import re
import math
from dataclasses import dataclass, field
from typing import Callable, Optional, List, Tuple

SEVERITIES = ("critical", "high", "medium", "low", "info")
ACTIONS = ("mask", "redact", "tokenize", "block", "warn", "allow")
SENSITIVITIES = ("strict", "balanced", "lenient")

CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}
SENSITIVITY_FLOOR = {"strict": 1, "balanced": 2, "lenient": 3}


# ---------------------------------------------------------------------------
# Validators
# ---------------------------------------------------------------------------

def luhn_check(raw: str) -> bool:
    digits = [int(c) for c in raw if c.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_check(raw: str) -> bool:
    s = raw.replace(" ", "").upper()
    if not (15 <= len(s) <= 34):
        return False
    rearranged = s[4:] + s[:4]
    converted = ""
    for ch in rearranged:
        converted += str(int(ch, 36)) if ch.isalpha() else ch
    try:
        return int(converted) % 97 == 1
    except ValueError:
        return False


def aba_routing_check(raw: str) -> bool:
    digits = [int(c) for c in raw if c.isdigit()]
    if len(digits) != 9:
        return False
    total = (
        3 * (digits[0] + digits[3] + digits[6])
        + 7 * (digits[1] + digits[4] + digits[7])
        + 1 * (digits[2] + digits[5] + digits[8])
    )
    return total % 10 == 0


_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def verhoeff_check(raw: str) -> bool:
    digits = [int(c) for c in raw if c.isdigit()]
    if len(digits) != 12:
        return False
    c = 0
    for i, d in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][d]]
    return c == 0


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def rfc1918_private(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or a == 127


# ---------------------------------------------------------------------------
# Rule / Category model
# ---------------------------------------------------------------------------

@dataclass
class Rule:
    id: str
    label: str
    kind: str  # "regex" | "keyword" | "entropy"
    confidence: str = "medium"
    severity: Optional[str] = None  # overrides category default if set
    pattern: Optional[str] = None
    flags: int = re.IGNORECASE
    validator: Optional[Callable[[str], bool]] = None
    capture_group: int = 0  # which regex group to treat as the sensitive span
    keywords: Tuple[str, ...] = ()
    compiled: Optional[re.Pattern] = field(default=None, repr=False)

    def compile(self):
        if self.kind == "regex" and self.compiled is None:
            self.compiled = re.compile(self.pattern, self.flags)
        if self.kind == "keyword" and self.compiled is None:
            escaped = "|".join(re.escape(k) for k in self.keywords)
            self.compiled = re.compile(rf"\b(?:{escaped})\b", re.IGNORECASE)
        return self.compiled


@dataclass
class Category:
    id: str
    label: str
    description: str
    default_severity: str
    default_action: str
    rules: List[Rule]


def _r(id, label, pattern, confidence="medium", severity=None, validator=None,
       capture_group=0, flags=re.IGNORECASE):
    return Rule(id=id, label=label, kind="regex", pattern=pattern, confidence=confidence,
                severity=severity, validator=validator, capture_group=capture_group, flags=flags)


def _kw(id, label, keywords, confidence="low", severity=None):
    return Rule(id=id, label=label, kind="keyword", keywords=tuple(keywords),
                confidence=confidence, severity=severity)


CATEGORIES: List[Category] = [
    Category(
        id="pii_contact", label="PII — Contact Info",
        description="Email addresses, phone numbers, mailing addresses, dates of birth.",
        default_severity="medium", default_action="mask",
        rules=[
            _r("email", "Email address", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
               confidence="high"),
            _r("phone", "Phone number",
               r"(?<!\d)(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)",
               confidence="high"),
            _r("phone_intl", "Phone number (international, + prefix)",
               r"(?<!\d)\+\d{1,3}[-.\s]?\d{2,4}[-.\s]?\d{3,4}[-.\s]?\d{3,4}(?!\d)",
               confidence="high"),
            _r("phone_contextual", "Phone number (contextual, no separators)",
               r"\b(?:phone|mobile|cell|tel|telephone|contact number|call me at)\b\D{0,12}"
               r"(\d[\d\-.\s]{6,14}\d)",
               confidence="medium", capture_group=1),
            _r("address", "Street address",
               r"\b\d{1,5}\s+(?:[A-Z][a-z]+\s){1,4}(?:Street|St|Avenue|Ave|Boulevard|Blvd|Road|Rd|"
               r"Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl)\.?\b", confidence="medium"),
            _r("dob", "Date of birth",
               r"\b(?:DOB|date of birth|born on)\s*[:\-]?\s*(\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}|"
               r"[A-Z][a-z]+\s\d{1,2},?\s\d{4})\b", confidence="high", capture_group=1),
        ],
    ),
    Category(
        id="pii_identity", label="PII — Identity",
        description="Heuristic full-name detection near first-person context. Lower confidence.",
        default_severity="low", default_action="warn",
        rules=[
            _r("full_name", "Full name (heuristic)",
               r"(?:(?i:my name is|i am|i'm|this is))\s+([A-Z][a-z]+\s+[A-Z][a-z]+)",
               confidence="low", flags=0, capture_group=1),
        ],
    ),
    Category(
        id="government_id", label="Government / National IDs",
        description="SSN, passport, driver's license, Aadhaar, PAN, EIN.",
        default_severity="critical", default_action="tokenize",
        rules=[
            _r("us_ssn", "US Social Security Number",
               r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b", confidence="high"),
            _r("us_passport", "US passport number",
               r"\bpassport\s*(?:no\.?|number)?\s*[:#]?\s*([A-Z0-9]{6,9})\b",
               confidence="medium", capture_group=1),
            _r("us_dl", "Driver's license number",
               r"\bdriver.?s?\s*licen[sc]e\s*(?:no\.?|number)?\s*[:#]?\s*([A-Z0-9]{6,12})\b",
               confidence="medium", capture_group=1),
            _r("aadhaar", "India Aadhaar number", r"\b\d{4}\s?\d{4}\s?\d{4}\b",
               confidence="high", validator=verhoeff_check),
            _r("pan_india", "India PAN number", r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", confidence="high"),
            _r("us_ein", "US EIN / Tax ID", r"\b\d{2}-\d{7}\b", confidence="low"),
        ],
    ),
    Category(
        id="financial", label="Financial Data",
        description="Credit cards, IBAN, routing numbers, SWIFT/BIC, CVV, crypto wallets.",
        default_severity="critical", default_action="mask",
        rules=[
            _r("credit_card", "Credit card number",
               r"\b(?:\d[ \-]?){13,19}\b", confidence="high", validator=luhn_check),
            _r("iban", "IBAN", r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b",
               confidence="high", validator=iban_check),
            _r("bank_account_number", "Bank account number (contextual)",
               r"\b(?:bank\s*account|account)\s*(?:no\.?|number|#)\b\D{0,12}"
               r"(\d[\d\-]{5,17}\d)\b",
               confidence="high", capture_group=1),
            _r("routing_number", "US bank routing number",
               r"\brouting\s*(?:no\.?|number|#)?\s*[:#]?\s*(\d{9})\b",
               confidence="high", validator=aba_routing_check, capture_group=1),
            _r("swift_bic", "SWIFT / BIC code",
               r"\b(?:swift|bic)\s*(?:code)?\s*[:#]?\s*([A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\b",
               confidence="high", capture_group=1),
            _r("cvv", "Card CVV/CVC",
               r"\b(?:cvv|cvc|security code)\s*[:#]?\s*(\d{3,4})\b",
               confidence="medium", capture_group=1),
            _r("crypto_btc", "Bitcoin wallet address",
               r"\b(?:bc1[a-z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b", confidence="medium"),
            _r("crypto_eth", "Ethereum wallet address", r"\b0x[a-fA-F0-9]{40}\b",
               confidence="high"),
        ],
    ),
    Category(
        id="credentials_secrets", label="Credentials & Secrets",
        description="Cloud/API keys, tokens, private keys, passwords, connection strings.",
        default_severity="critical", default_action="block",
        rules=[
            _r("aws_access_key", "AWS access key ID", r"\bAKIA[0-9A-Z]{16}\b", confidence="high"),
            _r("aws_secret_key", "AWS secret access key (contextual)",
               r"\baws.{0,20}?secret.{0,20}?[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?",
               confidence="high", capture_group=1),
            _r("gcp_api_key", "GCP API key", r"\bAIza[0-9A-Za-z\-_]{35}\b", confidence="high"),
            _r("azure_key", "Azure key (contextual)",
               r"\bazure.{0,20}?key.{0,20}?[:=]\s*['\"]?([A-Za-z0-9/+=]{32,44})['\"]?",
               confidence="medium", capture_group=1),
            _r("github_token", "GitHub token", r"\bgh[poursa]_[A-Za-z0-9]{36,255}\b",
               confidence="high"),
            _r("slack_token", "Slack token", r"\bxox[baprs]-[A-Za-z0-9-]{10,72}\b",
               confidence="high"),
            _r("stripe_key", "Stripe key", r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,99}\b",
               confidence="high"),
            _r("generic_api_key", "Generic API key (contextual)",
               r"\bapi[_\-]?key\b\s*[:=]\s*['\"]?([A-Za-z0-9\-_]{16,64})['\"]?",
               confidence="medium", capture_group=1),
            _r("bearer_token", "Bearer token", r"\bBearer\s+([A-Za-z0-9\-_.]{20,500})\b",
               confidence="medium", capture_group=1),
            _r("jwt", "JWT token", r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
               confidence="high"),
            _r("pem_private_key", "PEM private key block",
               r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]+?-----END "
               r"(?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", confidence="high"),
            _r("password_context", "Password (contextual)",
               r"\b(?:password|pwd|passwd)\b\s*[:=]\s*['\"]?(\S{4,64})['\"]?",
               confidence="medium", capture_group=1),
            _r("db_conn_string", "Database connection string with credentials",
               r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s]+:[^@\s]+@\S+",
               confidence="high"),
        ],
    ),
    Category(
        id="secret_entropy", label="Unknown High-Entropy Secrets",
        description="Catch-all: flags long random-looking tokens that don't match a known key "
                    "format (Shannon entropy heuristic).",
        default_severity="medium", default_action="warn",
        rules=[
            Rule(id="entropy_token", label="High-entropy token", kind="entropy",
                 confidence="low", severity="medium"),
        ],
    ),
    Category(
        id="health", label="Health Information (PHI)",
        description="Medical record numbers, insurance IDs, condition/diagnosis mentions.",
        default_severity="high", default_action="redact",
        rules=[
            _r("medical_record", "Medical record number",
               r"\b(?:MRN|medical record number)\s*[:#]?\s*([A-Z0-9]{6,12})\b",
               confidence="high", capture_group=1),
            _r("insurance_id", "Insurance / member ID",
               r"\b(?:insurance\s*(?:id|member id|policy number)|member id)\s*[:#]?\s*"
               r"([A-Z0-9\-]{6,15})\b", confidence="medium", capture_group=1),
            _kw("condition_keywords", "Medical condition keyword", [
                "diabetes", "HIV", "anxiety disorder", "schizophrenia", "bipolar disorder",
                "pregnant", "pregnancy", "epilepsy", "chemotherapy", "psychiatric",
                "substance abuse",
            ], confidence="medium", severity="medium"),
            # "AIDS", "cancer", and "depression" are common non-medical words too
            # (hearing aids, zodiac Cancer, economic depression) — these need either a
            # case-sensitive acronym match or nearby clinical context to stay precise.
            _r("aids_acronym", "Medical condition keyword (AIDS)", r"\bAIDS\b",
               confidence="medium", severity="medium", flags=0),
            _r("cancer_contextual", "Medical condition keyword (cancer, contextual)",
               r"\b(?:diagnosed with|battling|history of|treatment for|fighting|"
               r"survivor of|have|has|had)\s+(?:\w+\s+){0,2}cancer\b|"
               r"\bcancer\s+(?:diagnosis|treatment|patient|survivor|screening|remission)\b",
               confidence="medium", severity="medium"),
            _r("depression_contextual", "Medical condition keyword (depression, contextual)",
               r"\b(?:diagnosed with|suffering from|battling|history of|treated for|"
               r"have|has|had)\s+(?:clinical |major )?depression\b|\bclinical depression\b|"
               r"\bmajor depressive disorder\b",
               confidence="medium", severity="medium"),
        ],
    ),
    Category(
        id="corporate_confidential", label="Corporate / Confidential",
        description="Confidentiality markers, internal hostnames, configurable codename list.",
        default_severity="high", default_action="warn",
        rules=[
            _kw("confidential_marker", "Confidentiality marker", [
                "confidential", "internal use only", "do not distribute",
                "proprietary and confidential", "strictly private",
            ], confidence="high"),
        ],
    ),
    Category(
        id="network_infra", label="Network / Infrastructure",
        description="IP addresses (public/private) and MAC addresses.",
        default_severity="low", default_action="warn",
        rules=[
            _r("ipv4_private", "IPv4 address (private / RFC1918)",
               r"\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}"
               r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b",
               confidence="high", validator=rfc1918_private),
            _r("ipv4_public", "IPv4 address (public)",
               r"\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}"
               r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b",
               confidence="high", validator=lambda ip: not rfc1918_private(ip)),
            _r("ipv6", "IPv6 address", r"\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b",
               confidence="medium"),
            _r("mac_address", "MAC address", r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b",
               confidence="high"),
        ],
    ),
    Category(
        id="custom", label="Custom Rules",
        description="User-defined keyword/regex rules added from the Configuration tab.",
        default_severity="medium", default_action="warn",
        rules=[],  # populated dynamically from policy.json at scan time
    ),
]

CATEGORY_BY_ID = {c.id: c for c in CATEGORIES}

for _cat in CATEGORIES:
    for _rule in _cat.rules:
        _rule.compile()
