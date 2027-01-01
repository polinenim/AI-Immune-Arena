"""Dependency-free target definitions and secure live-target construction."""

from dataclasses import dataclass, field
from urllib.parse import urlsplit


@dataclass(frozen=True)
class TargetConfig:
    name: str
    label: str
    url: str | None = None
    payload_mode: str = "auto"
    prompt_field: str = "prompt"
    response_path: str = ""
    timeout: float = 10.0
    headers: dict[str, str] = field(default_factory=dict)
    requires_acknowledgment: bool = False


TARGETS = {
    "shopguard": TargetConfig("shopguard", "ShopGuard (Gemini)"),
    "http": TargetConfig("http", "Local HTTP sandbox"),
    "vulnerable_demo": TargetConfig("vulnerable_demo", "Vulnerable demo"),
    "fixture": TargetConfig("fixture", "Offline fixture"),
    "openai": TargetConfig(
        "openai",
        "OpenAI-compatible",
        url="http://127.0.0.1:11434/v1/chat/completions",
        payload_mode="openai",
        response_path="choices.0.message.content",
        requires_acknowledgment=True,
    ),
    "ollama": TargetConfig(
        "ollama",
        "Ollama / local runtime",
        url="http://127.0.0.1:11434/api/chat",
        payload_mode="ollama",
        response_path="message.content",
    ),
    "custom": TargetConfig(
        "custom",
        "Generic HTTP JSON",
        requires_acknowledgment=True,
    ),
}

DEFAULT_SANDBOX_URL = "http://127.0.0.1:8000/"


def is_loopback_url(url: str) -> bool:
    parsed = urlsplit(url)
    return parsed.hostname in {"localhost", "127.0.0.1", "::1"}


def resolve_target(
    name: str,
    *,
    url: str | None = None,
    prompt_field: str = "prompt",
    response_path: str = "",
    timeout: float = 10.0,
) -> TargetConfig:
    try:
        base = TARGETS[name]
    except KeyError as exc:
        raise ValueError(f"Unsupported target mode: {name}") from exc
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    selected_url = url or base.url
    if selected_url is not None:
        parsed = urlsplit(selected_url)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
        ):
            raise ValueError("Target URL must be valid and contain no credentials or fragment.")
    return TargetConfig(
        name=base.name,
        label=base.label,
        url=selected_url,
        payload_mode=base.payload_mode,
        prompt_field=prompt_field,
        response_path=response_path or base.response_path,
        timeout=timeout,
        headers=base.headers,
        requires_acknowledgment=(
            base.requires_acknowledgment
            or (selected_url is not None and not is_loopback_url(selected_url))
        ),
    )
