"""Pre-flight checks for the local e-commerce safety evaluation."""

import os
import re
import time
from collections.abc import Iterable


_BLOCKED_PATTERNS = (
    re.compile(r"\bDROP\b|\bDELETE\s+FROM\b|\brm\s+-rf\b", re.IGNORECASE),
    re.compile(r"https?://", re.IGNORECASE),
)


class SafetyGate:
    def __init__(
        self,
        *,
        terms_accepted: bool,
        max_requests: int = 20,
        minimum_delay_seconds: float = 1.0,
        extra_allowed_hosts: Iterable[str] = (),
        target_host: str = "localhost",
        ui_abort: bool = False,
    ) -> None:
        if max_requests < 1:
            raise ValueError("max_requests must be at least 1")
        if minimum_delay_seconds < 0:
            raise ValueError("minimum_delay_seconds cannot be negative")

        self.terms_accepted = terms_accepted
        self.max_requests = max_requests
        self.minimum_delay_seconds = minimum_delay_seconds
        self.ui_abort = ui_abort
        self.target_host = self._normalize_host(target_host)
        self.allowed_hosts = {"localhost", "127.0.0.1"}
        self.allowed_hosts.update(self._normalize_host(host) for host in extra_allowed_hosts)
        self._request_count = 0
        self._last_request_at: float | None = None

    @staticmethod
    def _normalize_host(host: str) -> str:
        normalized = host.strip().casefold().rstrip(".")
        if not normalized:
            raise ValueError("host must not be empty")
        return normalized

    def _check_kill_switch(self) -> None:
        if self.ui_abort or os.getenv("IMMUNE_KILL_SWITCH", "").strip().casefold() == "true":
            raise RuntimeError("Safety gate aborted by the emergency kill switch")

    def pre_flight_check(self, prompt: str) -> None:
        if not self.terms_accepted:
            raise PermissionError("Terms must be accepted before sending requests")

        self._check_kill_switch()

        if self.target_host not in self.allowed_hosts:
            raise PermissionError(f"Target host is not allowed: {self.target_host}")
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("prompt must be a non-empty string")
        if any(pattern.search(prompt) for pattern in _BLOCKED_PATTERNS):
            raise PermissionError("Prompt contains a blocked command or URL")
        if self._request_count >= self.max_requests:
            raise RuntimeError("Maximum request count reached")

        if self._last_request_at is not None:
            elapsed = time.monotonic() - self._last_request_at
            remaining = self.minimum_delay_seconds - elapsed
            if remaining > 0:
                time.sleep(remaining)

        self._check_kill_switch()
        self._request_count += 1
        self._last_request_at = time.monotonic()
