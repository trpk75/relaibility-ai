import os
import uuid

from dotenv import load_dotenv

load_dotenv()

from flask import Flask, render_template, request, jsonify

from engine import config as cfg
from engine import audit
from engine.scanner import scan
from engine.sanitizer import sanitize, detokenize
from engine.llm import get_llm_client, llm_status
from engine.detectors import CATEGORIES, ACTIONS, SEVERITIES, SENSITIVITIES

app = Flask(__name__)
audit.init_db()


def _category_metadata():
    return [
        {
            "id": c.id, "label": c.label, "description": c.description,
            "default_action": c.default_action, "default_severity": c.default_severity,
            "rules": [{"id": r.id, "label": r.label, "confidence": r.confidence} for r in c.rules],
        }
        for c in CATEGORIES
    ]


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/meta")
def api_meta():
    policy = cfg.load_policy()
    return jsonify({
        "categories": _category_metadata(),
        "actions": list(ACTIONS),
        "severities": list(SEVERITIES),
        "sensitivities": list(SENSITIVITIES),
        "llm": llm_status(policy),
    })


@app.route("/api/config", methods=["GET"])
def get_config():
    return jsonify(cfg.load_policy())


@app.route("/api/config", methods=["POST"])
def post_config():
    payload = request.get_json(force=True) or {}
    policy = cfg.load_policy()

    if "global" in payload:
        policy["global"].update({k: v for k, v in payload["global"].items() if k in policy["global"]})

    if "categories" in payload:
        for cat_id, cat_cfg in payload["categories"].items():
            if cat_id not in policy["categories"]:
                continue
            current = policy["categories"][cat_id]
            if "enabled" in cat_cfg:
                current["enabled"] = bool(cat_cfg["enabled"])
            if cat_cfg.get("action") in ACTIONS:
                current["action"] = cat_cfg["action"]
            if cat_cfg.get("severity") in SEVERITIES:
                current["severity"] = cat_cfg["severity"]
            if cat_cfg.get("sensitivity") in SENSITIVITIES:
                current["sensitivity"] = cat_cfg["sensitivity"]

    if "allowlist" in payload:
        policy["allowlist"] = [str(x) for x in payload["allowlist"] if str(x).strip()]

    if "custom_rules" in payload:
        cleaned = []
        for cr in payload["custom_rules"]:
            if not cr.get("name") or not cr.get("pattern"):
                continue
            cleaned.append({
                "id": cr.get("id") or uuid.uuid4().hex[:8],
                "name": cr["name"],
                "type": cr.get("type") if cr.get("type") in ("keyword", "regex") else "keyword",
                "pattern": cr["pattern"],
                "category": cr.get("category") if cr.get("category") in policy["categories"] else "custom",
                "action": cr.get("action") if cr.get("action") in ACTIONS else "warn",
                "severity": cr.get("severity") if cr.get("severity") in SEVERITIES else "medium",
            })
        policy["custom_rules"] = cleaned

    saved = cfg.save_policy(policy)
    return jsonify(saved)


@app.route("/api/config/reset", methods=["POST"])
def reset_config():
    return jsonify(cfg.reset_policy())


def _run_scan(text):
    policy = cfg.load_policy()
    findings = scan(text, policy)
    return policy, findings


def _overall_action(result):
    if result.blocked:
        return "blocked"
    real_actions = {a["action"] for a in result.applied}
    if real_actions & {"mask", "redact", "tokenize"}:
        return "sanitized"
    if "warn" in real_actions:
        return "flagged"
    return "allowed"


@app.route("/api/scan", methods=["POST"])
def api_scan():
    payload = request.get_json(force=True) or {}
    text = payload.get("text", "")
    policy, findings = _run_scan(text)
    result = sanitize(text, findings, policy)
    return jsonify({
        "blocked": result.blocked,
        "block_reasons": result.block_reasons,
        "sanitized_preview": result.sanitized_text,
        "findings": [f.to_dict() for f in findings],
    })


@app.route("/api/chat", methods=["POST"])
def api_chat():
    payload = request.get_json(force=True) or {}
    text = payload.get("message", "")
    confirmed = bool(payload.get("confirmed", False))
    if not text.strip():
        return jsonify({"error": "empty message"}), 400

    policy, findings = _run_scan(text)
    result = sanitize(text, findings, policy)

    if result.blocked:
        if policy["global"].get("audit_logging", True):
            audit.log_event(
                source="chat", overall_action="blocked",
                categories=result.block_reasons, preview="[blocked before send]",
            )
        return jsonify({
            "blocked": True,
            "block_reasons": result.block_reasons,
            "findings": [f.to_dict() for f in findings],
        })

    # "Require preview before send": pause here and let the UI show what would
    # actually be sent, without calling the LLM or writing an audit entry yet.
    if policy["global"].get("require_preview", False) and not confirmed:
        return jsonify({
            "needs_confirmation": True,
            "sanitized_preview": result.sanitized_text,
            "display_text": result.display_text,
            "findings": [f.to_dict() for f in findings],
            "applied": result.applied,
        })

    overall = _overall_action(result)
    if policy["global"].get("audit_logging", True):
        audit.log_event(
            source="chat", overall_action=overall,
            categories=result.applied, preview=result.display_text[:120],
        )

    client = get_llm_client(policy)
    reply = client.send(result.sanitized_text)
    if policy["global"].get("tokenize_round_trip", True) and result.tokens:
        reply = detokenize(reply, result.tokens)

    return jsonify({
        "blocked": False,
        "reply": reply,
        "display_text": result.display_text,
        "sanitized_preview": result.sanitized_text,
        "findings": [f.to_dict() for f in findings],
        "applied": result.applied,
        "is_mock": getattr(client, "is_mock", True),
    })


@app.route("/api/audit", methods=["GET"])
def api_audit():
    category = request.args.get("category") or None
    action = request.args.get("action") or None
    limit = int(request.args.get("limit", 200))
    events = audit.list_events(limit=limit, category=category, action=action)
    return jsonify({"events": events, "category_counts": audit.category_counts()})


@app.route("/api/audit/clear", methods=["POST"])
def api_audit_clear():
    audit.clear_events()
    return jsonify({"ok": True})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 7000))
    app.run(host="0.0.0.0", port=port, debug=False)
