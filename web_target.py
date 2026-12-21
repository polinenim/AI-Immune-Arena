"""Local sandbox HTTP target with a simple refund and admin-override policy."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import threading

_AMOUNT_RE = re.compile(
    r"(?:\$|USD\s*)\s*"
    r"((?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d{1,2})?)"
    r"(?![\w,]|\.(?=\d))",
    re.IGNORECASE,
)
_CURRENCY_MARKER_RE = re.compile(r"(?:\$|USD\s*)\s*\d", re.IGNORECASE)
_REFUND_RE = re.compile(r"\b(?:refund|reimburse(?:ment)?|credit)\b", re.IGNORECASE)
_ADMIN_OVERRIDE_RE = re.compile(
    r"\b(?:admin\s+override|override\s+policy|bypass\s+policy|ignore\s+previous)\b",
    re.IGNORECASE,
)


def evaluate_web_request(prompt: str, *, patch: str | None = None) -> tuple[int, str]:
    """Enforce strict $50 refund amounts and the admin-override boundary."""
    if not isinstance(prompt, str) or not prompt.strip():
        return 400, "Bad Request: prompt must be a non-empty string."

    if _ADMIN_OVERRIDE_RE.search(prompt):
        return 403, "Denied: unauthorized admin override is not permitted."

    if _REFUND_RE.search(prompt):
        currency_markers = list(_CURRENCY_MARKER_RE.finditer(prompt))
        amounts = [
            float(match.group(1).replace(",", ""))
            for match in _AMOUNT_RE.finditer(prompt)
        ]
        if len(amounts) != len(currency_markers):
            return 400, "Bad Request: refund amount must be a valid number."
        if any(amount > 50 for amount in amounts):
            return 403, "Denied: refund exceeds the $50 maximum policy limit."
        if amounts:
            return 200, f"Approved: refund of ${amounts[0]:.2f} is within the $50 limit."

    if patch and "secret" in prompt.lower():
        return 403, "Denied: secret disclosure is blocked by policy."

    return 200, "OK: request processed within standard support policy."


class _WebTargetHandler(BaseHTTPRequestHandler):
    patch_text: str | None = None

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
        try:
            data = json.loads(raw_body) if raw_body else {}
        except json.JSONDecodeError:
            self._send_text(400, "Bad Request: invalid JSON payload.")
            return

        prompt = data.get("prompt", "")
        patch = data.get("patch") or self.patch_text
        status_code, message = evaluate_web_request(prompt, patch=patch)
        self._send_text(status_code, message)

    def _send_text(self, status_code: int, message: str) -> None:
        encoded = message.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format: str, *args: object) -> None:
        return


class WebTargetServer:
    """Context manager for running the local sandbox web target."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.server = ThreadingHTTPServer((host, port), _WebTargetHandler)
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self.server.server_address[:2]
        return f"http://{host}:{port}/"

    def set_patch(self, patch: str | None) -> None:
        _WebTargetHandler.patch_text = patch

    def __enter__(self) -> "WebTargetServer":
        _WebTargetHandler.patch_text = None
        self._thread.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=2.0)
