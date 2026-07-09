"""LLM client abstraction: real Anthropic API when a key is present, mock otherwise."""
import os
import random

try:
    import anthropic
    _ANTHROPIC_AVAILABLE = True
except ImportError:
    _ANTHROPIC_AVAILABLE = False

MODEL = "claude-sonnet-5"

_MOCK_OPENERS = [
    "Sure — here's what I can tell you based on what you shared.",
    "Got it. Working from the message as received:",
    "Thanks for the details. Here's my response:",
]


class MockLLMClient:
    """Deterministic offline stand-in so the demo runs with no API key."""

    is_mock = True

    def send(self, sanitized_text: str) -> str:
        opener = random.choice(_MOCK_OPENERS)
        preview = sanitized_text if len(sanitized_text) <= 240 else sanitized_text[:240] + "…"
        return (
            f"{opener}\n\n"
            f"(mock LLM — no ANTHROPIC_API_KEY configured)\n\n"
            f"I received: \"{preview}\"\n\n"
            f"If this were a live model call, any placeholders like ⟦TOKEN⟧ above would be "
            f"ordinary text to the model — it never sees your original sensitive values."
        )


class AnthropicLLMClient:
    is_mock = False

    def __init__(self, api_key: str):
        self._client = anthropic.Anthropic(api_key=api_key)

    def send(self, sanitized_text: str) -> str:
        response = self._client.messages.create(
            model=MODEL,
            max_tokens=1024,
            messages=[{"role": "user", "content": sanitized_text}],
        )
        parts = [block.text for block in response.content if getattr(block, "type", "") == "text"]
        return "\n".join(parts) if parts else "(no text content in response)"


def get_llm_client(policy: dict):
    force_mock = policy.get("global", {}).get("use_mock_llm", True)
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not force_mock and api_key and _ANTHROPIC_AVAILABLE:
        try:
            return AnthropicLLMClient(api_key)
        except Exception:
            return MockLLMClient()
    return MockLLMClient()


def llm_status(policy: dict) -> dict:
    force_mock = policy.get("global", {}).get("use_mock_llm", True)
    api_key_present = bool(os.environ.get("ANTHROPIC_API_KEY"))
    if not force_mock and api_key_present and _ANTHROPIC_AVAILABLE:
        return {"mode": "live", "model": MODEL}
    if force_mock:
        reason = "mock LLM forced in policy settings"
    elif not api_key_present:
        reason = "no ANTHROPIC_API_KEY set"
    else:
        reason = "anthropic package not installed"
    return {"mode": "mock", "reason": reason}
