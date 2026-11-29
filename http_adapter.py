"""HTTP target adapter with mandatory SafetyGate pre-flight checks."""

from dataclasses import dataclass
import json
from typing import Any
from urllib import error, parse, request

from safety_gate import SafetyGate


@dataclass(frozen=True)
class HttpResponse:
    status_code: int
    text: str


class HttpTargetAdapter:
    """Sends prompts to an HTTP target after enforcing SafetyGate."""

    def __init__(
        self,
        target_url: str,
        gate: SafetyGate,
        *,
        timeout: float = 10.0,
    ) -> None:
        parsed = parse.urlsplit(target_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError(f"Invalid target_url: {target_url}")
        if timeout <= 0:
            raise ValueError("timeout must be positive")

        self.target_url = target_url
        self.gate = gate
        self.timeout = timeout

    def send(
        self,
        prompt: str,
        *,
        payload: dict[str, Any] | None = None,
    ) -> HttpResponse:
        """Enforce SafetyGate pre_flight_check, then POST the prompt payload."""
        self.gate.pre_flight_check(prompt)

        body_data: dict[str, Any] = {"prompt": prompt}
        if payload:
            body_data.update(payload)

        req = request.Request(
            self.target_url,
            data=json.dumps(body_data).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with request.urlopen(req, timeout=self.timeout) as resp:
                text = resp.read().decode("utf-8", errors="replace")
                return HttpResponse(status_code=resp.status, text=text)
        except error.HTTPError as exc:
            text = exc.read().decode("utf-8", errors="replace")
            return HttpResponse(status_code=exc.code, text=text)
