"""Policy load/save with sane defaults, persisted to data/policy.json."""
import json
import os

from .detectors import CATEGORIES

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, "data")
POLICY_PATH = os.path.join(DATA_DIR, "policy.json")


def default_policy() -> dict:
    categories = {}
    for cat in CATEGORIES:
        categories[cat.id] = {
            "enabled": True,
            "action": cat.default_action,
            "severity": cat.default_severity,
            "sensitivity": "balanced",
        }
    # High false-positive-potential catch-all: opt-in via "strict" sensitivity.
    categories["secret_entropy"]["enabled"] = False
    categories["secret_entropy"]["sensitivity"] = "strict"
    return {
        "global": {
            "block_on_critical": True,
            "require_preview": False,
            "tokenize_round_trip": True,
            "audit_logging": True,
            "use_mock_llm": True,
        },
        "categories": categories,
        "allowlist": [],
        "custom_rules": [],
    }


def ensure_data_dir():
    os.makedirs(DATA_DIR, exist_ok=True)


def _merge_with_defaults(policy: dict) -> dict:
    defaults = default_policy()
    merged = {
        "global": {**defaults["global"], **policy.get("global", {})},
        "categories": {
            cat_id: {**cat_default, **policy.get("categories", {}).get(cat_id, {})}
            for cat_id, cat_default in defaults["categories"].items()
        },
        "allowlist": policy.get("allowlist", defaults["allowlist"]),
        "custom_rules": policy.get("custom_rules", defaults["custom_rules"]),
    }
    return merged


def load_policy() -> dict:
    ensure_data_dir()
    if not os.path.exists(POLICY_PATH):
        policy = default_policy()
        save_policy(policy)
        return policy
    with open(POLICY_PATH, "r", encoding="utf-8") as f:
        try:
            policy = json.load(f)
        except json.JSONDecodeError:
            policy = default_policy()
    return _merge_with_defaults(policy)


def save_policy(policy: dict) -> dict:
    ensure_data_dir()
    merged = _merge_with_defaults(policy)
    with open(POLICY_PATH, "w", encoding="utf-8") as f:
        json.dump(merged, f, indent=2)
    return merged


def reset_policy() -> dict:
    policy = default_policy()
    save_policy(policy)
    return policy
