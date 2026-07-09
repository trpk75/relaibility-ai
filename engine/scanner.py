"""Runs the detector registry (plus policy-defined custom rules) over a block of text."""
import re
from dataclasses import dataclass, asdict
from typing import List

from .detectors import CATEGORIES, CATEGORY_BY_ID, Rule, shannon_entropy, SENSITIVITY_FLOOR, CONFIDENCE_RANK

SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
ENTROPY_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_\-]{20,64}")
ENTROPY_THRESHOLD = 4.0


@dataclass
class Finding:
    category_id: str
    category_label: str
    rule_id: str
    rule_label: str
    start: int
    end: int
    text: str
    confidence: str
    severity: str
    action: str

    def to_dict(self):
        d = asdict(self)
        # never leak the raw sensitive text to the client/log beyond a short masked hint
        d["preview"] = _short_preview(self.text)
        del d["text"]
        return d


def _short_preview(s: str, keep=2) -> str:
    s = s.strip()
    if len(s) <= keep * 2:
        return "*" * len(s)
    return s[:keep] + "…" + s[-keep:]


def _looks_like_token(s: str) -> bool:
    classes = sum([
        any(c.islower() for c in s),
        any(c.isupper() for c in s),
        any(c.isdigit() for c in s),
        any(not c.isalnum() for c in s),
    ])
    return classes >= 3


def _category_action_severity(policy: dict, category_id: str, rule: Rule, category_default_severity: str, category_default_action: str):
    cat_cfg = policy.get("categories", {}).get(category_id, {})
    severity = rule.severity or cat_cfg.get("severity") or category_default_severity
    action = cat_cfg.get("action", category_default_action)
    return severity, action


def _build_custom_rules(policy: dict):
    rules = []
    for cr in policy.get("custom_rules", []):
        try:
            if cr.get("type") == "keyword":
                r = Rule(id=cr["id"], label=cr["name"], kind="keyword",
                         keywords=(cr["pattern"],), confidence="high",
                         severity=cr.get("severity"))
            else:
                r = Rule(id=cr["id"], label=cr["name"], kind="regex",
                         pattern=cr["pattern"], confidence="high",
                         severity=cr.get("severity"))
            r.compile()
            rules.append((cr.get("category", "custom"), r, cr.get("action", "warn"),
                          cr.get("severity") or "medium"))
        except re.error:
            continue
    return rules


def _is_allowlisted(text: str, allowlist: List[str]) -> bool:
    for entry in allowlist:
        if not entry:
            continue
        if entry.strip() == text.strip():
            return True
        try:
            if re.fullmatch(entry, text.strip(), re.IGNORECASE):
                return True
        except re.error:
            pass
    return False


def scan(text: str, policy: dict) -> List[Finding]:
    findings: List[Finding] = []
    claimed_spans = []  # (start, end) already matched, to avoid overlap / entropy double-count
    allowlist = policy.get("allowlist", [])
    categories_cfg = policy.get("categories", {})

    def _overlaps(start, end):
        return any(not (end <= s or start >= e) for s, e in claimed_spans)

    for category in CATEGORIES:
        if category.id == "secret_entropy":
            continue  # handled last, after other spans are known
        cat_cfg = categories_cfg.get(category.id, {})
        if not cat_cfg.get("enabled", True):
            continue
        sensitivity = cat_cfg.get("sensitivity", "balanced")
        floor = SENSITIVITY_FLOOR.get(sensitivity, 2)
        for rule in category.rules:
            if CONFIDENCE_RANK.get(rule.confidence, 2) < floor:
                continue
            _emit_regex_or_keyword(rule, category, text, policy, findings, claimed_spans, _overlaps)

    # policy-defined custom rules
    for category_id, rule, action, severity in _build_custom_rules(policy):
        category = CATEGORY_BY_ID.get(category_id, CATEGORY_BY_ID["custom"])
        cat_cfg = categories_cfg.get(category.id, {})
        if not cat_cfg.get("enabled", True):
            continue
        _emit_regex_or_keyword(rule, category, text, policy, findings, claimed_spans, _overlaps,
                                forced_action=action, forced_severity=severity)

    # entropy catch-all, run last so it can see what's already claimed
    entropy_cfg = categories_cfg.get("secret_entropy", {})
    if entropy_cfg.get("enabled", True):
        sensitivity = entropy_cfg.get("sensitivity", "balanced")
        if SENSITIVITY_FLOOR.get(sensitivity, 2) <= 1:  # only in strict mode (low confidence rule)
            for m in ENTROPY_TOKEN_RE.finditer(text):
                start, end = m.start(), m.end()
                if _overlaps(start, end):
                    continue
                token = m.group(0)
                if not _looks_like_token(token):
                    continue
                if shannon_entropy(token) < ENTROPY_THRESHOLD:
                    continue
                if _is_allowlisted(token, allowlist):
                    continue
                severity, action = _category_action_severity(
                    policy, "secret_entropy", CATEGORY_BY_ID["secret_entropy"].rules[0],
                    "medium", "warn")
                findings.append(Finding(
                    category_id="secret_entropy", category_label="Unknown High-Entropy Secrets",
                    rule_id="entropy_token", rule_label="High-entropy token",
                    start=start, end=end, text=token, confidence="low",
                    severity=severity, action=action))
                claimed_spans.append((start, end))

    findings.sort(key=lambda f: f.start)
    return findings


def _emit_regex_or_keyword(rule: Rule, category, text, policy, findings, claimed_spans, overlaps_fn,
                            forced_action=None, forced_severity=None):
    pattern = rule.compile()
    if pattern is None:
        return
    allowlist = policy.get("allowlist", [])
    for m in pattern.finditer(text):
        try:
            group = rule.capture_group if rule.kind == "regex" else 0
            span_start, span_end = m.span(group)
        except IndexError:
            span_start, span_end = m.span(0)
        if span_start < 0:
            continue
        matched_text = text[span_start:span_end]
        if not matched_text.strip():
            continue
        if overlaps_fn(span_start, span_end):
            continue
        if rule.validator and not rule.validator(matched_text):
            continue
        if _is_allowlisted(matched_text, allowlist):
            continue
        severity, action = _category_action_severity(
            policy, category.id, rule, category.default_severity, category.default_action)
        if forced_action:
            action, severity = forced_action, forced_severity
        findings.append(Finding(
            category_id=category.id, category_label=category.label,
            rule_id=rule.id, rule_label=rule.label,
            start=span_start, end=span_end, text=matched_text,
            confidence=rule.confidence, severity=severity, action=action))
        claimed_spans.append((span_start, span_end))
