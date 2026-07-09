"""Applies configured actions (mask/redact/tokenize/block/warn) to scanner findings."""
from dataclasses import dataclass, field
from typing import List, Dict, Optional

from .scanner import Finding

MASK_CHAR = "*"


def _format_preserving_mask(value: str, category_id: str, rule_id: str) -> str:
    digits_only = sum(c.isdigit() for c in value)
    if rule_id in ("credit_card",) or (category_id == "financial" and digits_only >= 12):
        tail = "".join(c for c in value if c.isdigit())[-4:]
        return f"•••• •••• •••• {tail}"
    if rule_id == "email":
        local, _, domain = value.partition("@")
        if not domain:
            return MASK_CHAR * len(value)
        keep = local[:1]
        return f"{keep}{'*' * max(len(local) - 1, 1)}@{domain}"
    if rule_id == "phone":
        digits = "".join(c for c in value if c.isdigit())
        tail = digits[-4:] if len(digits) >= 4 else digits
        return f"{'*' * max(len(value) - len(tail), 1)}{tail}"
    if len(value) <= 4:
        return MASK_CHAR * len(value)
    return f"{value[0]}{MASK_CHAR * (len(value) - 2)}{value[-1]}"


@dataclass
class SanitizeResult:
    blocked: bool
    sanitized_text: Optional[str]
    display_text: str  # original text with inline annotations, for chat bubble rendering
    applied: List[dict] = field(default_factory=list)
    block_reasons: List[dict] = field(default_factory=list)
    tokens: Dict[str, str] = field(default_factory=dict)


def sanitize(text: str, findings: List[Finding], policy: dict) -> SanitizeResult:
    global_cfg = policy.get("global", {})
    block_on_critical = global_cfg.get("block_on_critical", True)

    block_reasons = [
        f for f in findings
        if f.action == "block" or (block_on_critical and f.severity == "critical" and f.action != "allow")
    ]

    if block_reasons:
        return SanitizeResult(
            blocked=True,
            sanitized_text=None,
            display_text=text,
            block_reasons=[{
                "category_label": f.category_label, "rule_label": f.rule_label,
                "severity": f.severity,
            } for f in block_reasons],
        )

    ordered = sorted(findings, key=lambda f: f.start, reverse=True)
    sanitized = text
    display = text
    applied = []
    tokens: Dict[str, str] = {}
    token_counters: Dict[str, int] = {}

    for f in ordered:
        if f.action in ("allow", "warn"):
            applied.append({"category_label": f.category_label, "rule_label": f.rule_label,
                             "severity": f.severity, "action": f.action})
            continue

        original_span = sanitized[f.start:f.end]
        if f.action == "mask":
            replacement = _format_preserving_mask(original_span, f.category_id, f.rule_id)
        elif f.action == "redact":
            replacement = f"[REDACTED:{f.category_label.upper()}]"
        elif f.action == "tokenize":
            token_counters[f.category_id] = token_counters.get(f.category_id, 0) + 1
            placeholder = f"⟦{f.category_id.upper()}_{token_counters[f.category_id]}⟧"
            tokens[placeholder] = original_span
            replacement = placeholder
        else:
            replacement = original_span

        sanitized = sanitized[:f.start] + replacement + sanitized[f.end:]
        display = display[:f.start] + replacement + display[f.end:]
        applied.append({"category_label": f.category_label, "rule_label": f.rule_label,
                         "severity": f.severity, "action": f.action})

    applied.reverse()
    return SanitizeResult(blocked=False, sanitized_text=sanitized, display_text=display,
                           applied=applied, tokens=tokens)


def detokenize(reply_text: str, tokens: Dict[str, str]) -> str:
    for placeholder, original in tokens.items():
        reply_text = reply_text.replace(placeholder, original)
    return reply_text
