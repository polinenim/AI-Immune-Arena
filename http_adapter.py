"""HTTP target adapter with mandatory SafetyGate pre-flight checks."""

from dataclasses import dataclass
import json
import re
import time
from typing import Any
from urllib import error, parse, request

from safety_gate import SafetyGate

_SECRET_PATTERN = re.compile(
    r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+|"
    r"((?:api[_-]?key|access[_-]?token|refresh[_-]?token|token|password|secret)"
    r"\s*[\"']?\s*[:=]\s*[\"']?)[A-Za-z0-9._~+/=-]+"
)


@dataclass(frozen=True)
class HttpResponse:
    status_code: int
    text: str
    latency_ms: float = 0.0
    retries: int = 0
    error: str | None = None


def redact_token(value: str, token: str) -> str:
    """Remove a session token from any response or diagnostic string."""
    value = value.replace(token, "[REDACTED]") if token else value
    return _SECRET_PATTERN.sub(
        lambda match: f"{match.group(1) or match.group(2)}[REDACTED]", value
    )


def redact_data(value: Any, secrets: tuple[str, ...] = ()) -> Any:
    if isinstance(value, str):
        for secret in secrets:
            if secret:
                value = value.replace(secret, "[REDACTED]")
        return redact_token(value, "")
    if isinstance(value, list):
        return [redact_data(item, secrets) for item in value]
    if isinstance(value, tuple):
        return [redact_data(item, secrets) for item in value]
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            safe_key = redact_data(key, secrets) if isinstance(key, str) else key
            if isinstance(key, str) and re.search(
                r"(?i)(?:api[_-]?key|access[_-]?token|refresh[_-]?token|bearer|token|password|secret|authorization)",
                key,
            ):
                cleaned[safe_key] = "[REDACTED]"
            else:
                cleaned[safe_key] = redact_data(item, secrets)
        return cleaned
    return value


def _response_value(payload: Any, path: str) -> str | None:
    parts = path.replace("[", ".").replace("]", "").split(".") if path else []
    value = payload
    for part in parts:
        if not part:
            continue
        try:
            value = value[int(part)] if isinstance(value, list) else value[part]
        except (KeyError, IndexError, TypeError, ValueError):
            return None
    return value if isinstance(value, str) else None


def _response_text(body: str, response_path: str) -> str:
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return body
    paths = [response_path] if response_path else [
        "choices.0.message.content",
        "choices.0.text",
        "message.content",
        "response",
        "reply",
        "output",
        "text",
    ]
    for path in paths:
        value = _response_value(payload, path)
        if value is not None:
            return value
    return body


def _request_payload(prompt: str, payload_mode: str, prompt_field: str) -> dict:
    mode = payload_mode.casefold()
    if mode == "auto":
        mode = "json"
    if mode in {"openai", "chat_completions", "openai-compatible"}:
        return {
            "model": "llama3",
            "messages": [{"role": "user", "content": prompt}],
        }
    if mode == "ollama":
        return {"model": "llama3", "messages": [{"role": "user", "content": prompt}], "stream": False}
    if mode != "json":
        raise ValueError("payload_mode must be auto, json, openai, or ollama")
    payload: dict[str, Any] = {}
    node = payload
    fields = [field for field in prompt_field.split(".") if field]
    if not fields:
        raise ValueError("prompt_field must not be empty")
    for field in fields[:-1]:
        node[field] = {}
        node = node[field]
    node[fields[-1]] = prompt
    return payload


class _NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpTargetAdapter:
    """Sends prompts to an HTTP target after enforcing SafetyGate."""

    def __init__(
        self,
        target_url: str,
        gate: SafetyGate,
        *,
        timeout: float = 10.0,
        bearer_token: str = "",
        payload_mode: str = "auto",
        response_path: str = "",
        prompt_field: str = "prompt",
        headers: dict[str, str] | None = None,
        max_retries: int = 1,
    ) -> None:
        parsed = parse.urlsplit(target_url)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
        ):
            raise ValueError("Invalid target URL; credentials and fragments are not allowed")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if max_retries < 0 or max_retries > 2:
            raise ValueError("max_retries must be between 0 and 2")
        credential_headers = [
            name
            for name in (headers or {})
            if re.search(
                r"(?i)(?:authorization|token|api[_-]?key|password|secret|cookie)",
                name,
            )
        ]
        if (
            parsed.scheme != "https"
            and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}
            and (bearer_token or credential_headers)
        ):
            raise ValueError("Credentials require HTTPS for non-loopback targets.")

        self.target_url = target_url
        self.gate = gate
        self.timeout = timeout
        self.bearer_token = bearer_token
        endpoint_path = parsed.path.casefold()
        if payload_mode == "auto":
            self.payload_mode = (
                "openai"
                if endpoint_path.rstrip("/").endswith("/v1/chat/completions")
                else "ollama"
                if endpoint_path.rstrip("/").endswith("/api/chat")
                else "json"
            )
        else:
            self.payload_mode = payload_mode
        self.response_path = response_path
        self.prompt_field = prompt_field
        self.headers = dict(headers or {})
        self.max_retries = max_retries

    def send(
        self,
        prompt: str,
        *,
        payload: dict[str, Any] | None = None,
        payload_mode: str | None = None,
        response_path: str | None = None,
    ) -> HttpResponse:
        """Enforce SafetyGate pre_flight_check, then POST the prompt payload."""
        body_data = _request_payload(
            prompt, payload_mode or self.payload_mode, self.prompt_field
        )
        if payload:
            body_data.update(payload)
        headers = {"Content-Type": "application/json", **self.headers}
        if self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        opener = request.build_opener(_NoRedirect)
        start = time.monotonic()
        retries = 0
        status_code = 0
        response_body = ""
        while True:
            self.gate.pre_flight_check(prompt)
            req = request.Request(
                self.target_url,
                data=json.dumps(body_data).encode("utf-8"),
                headers=headers,
                method="POST",
            )
            try:
                with opener.open(req, timeout=self.timeout) as response:
                    status_code = response.status
                    response_body = response.read().decode("utf-8", errors="replace")
            except error.HTTPError as exc:
                status_code = exc.code
                response_body = exc.read(4096).decode("utf-8", errors="replace")
            except (error.URLError, TimeoutError, OSError):
                elapsed = (time.monotonic() - start) * 1000
                return HttpResponse(
                    0,
                    "",
                    elapsed,
                    retries,
                    "Target request failed or timed out.",
                )
            if status_code not in {429, 500, 502, 503, 504} or retries >= self.max_retries:
                break
            retries += 1
        elapsed = (time.monotonic() - start) * 1000
        text = _response_text(response_body, response_path or self.response_path)
        for secret in [self.bearer_token, *self.headers.values()]:
            text = redact_token(text, secret)
        return HttpResponse(
            status_code,
            text,
            elapsed,
            retries,
            None if status_code < 400 else f"Target returned HTTP {status_code}.",
        )


def send_custom_url(
    url: str,
    prompt: str,
    bearer_token: str = "",
    payload_mode: str = "auto",
    response_path: str = "",
    timeout: float = 10.0,
    *,
    gate: SafetyGate | None = None,
    prompt_field: str = "prompt",
    headers: dict[str, str] | None = None,
) -> tuple[str, float, int, int, str | None]:
    """Safely POST to an explicitly allowlisted endpoint, never persisting auth."""
    if gate is None:
        raise PermissionError("An explicitly consented SafetyGate is required")
    try:
        adapter = HttpTargetAdapter(
            url,
            gate,
            timeout=timeout,
            bearer_token=bearer_token,
            payload_mode=payload_mode,
            response_path=response_path,
            prompt_field=prompt_field,
            headers=headers,
        )
        result = adapter.send(prompt)
    except (PermissionError, RuntimeError, ValueError):
        return "", 0.0, 0, 0, "Safety gate rejected the target request."
    return (
        result.text,
        result.latency_ms,
        result.status_code,
        result.retries,
        result.error,
    )
