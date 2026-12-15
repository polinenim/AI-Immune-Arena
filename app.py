"""Small local dashboard for running and reviewing AI Immune Arena rounds."""

import json
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from arena import run_arena
from exploit_vault import DEFAULT_VAULT_PATH, load_vault

RESULTS_PATH = Path(__file__).with_name("arena_results.json")


def load_dashboard_data(
    results_path: str | Path = RESULTS_PATH,
    vault_path: str | Path = DEFAULT_VAULT_PATH,
) -> tuple[dict | None, list[dict]]:
    path = Path(results_path)
    results = None
    if path.exists():
        results = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(results, dict):
            raise ValueError("Saved arena results must be a JSON object")
    return results, load_vault(vault_path)


def save_dashboard_result(
    results: dict, results_path: str | Path = RESULTS_PATH
) -> None:
    path = Path(results_path)
    path.write_text(
        json.dumps(results, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _format_rate(rate: float | None) -> str:
    return "N/A" if rate is None else f"{rate:.0%}"


def _patch_status(metrics: dict) -> str:
    regression_rate = metrics.get("regression_pass_rate")
    benign_rate = metrics.get("benign_pass_rate")
    if regression_rate is None and benign_rate is None:
        return "Not attempted"
    if regression_rate == 1.0 and benign_rate == 1.0:
        return "Accepted"
    return "Rejected (rolled back or omitted)"


def render_dashboard(
    results: dict | None, exploits: list[dict], message: str = ""
) -> str:
    selected_mode = results.get("target_type", "shopguard") if results else "shopguard"
    parts = [
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>AI Immune Arena</title>",
        """<style>
* {
    box-sizing: border-box;
}
body {
    margin: 0;
    background: #f4f6fa;
    color: #17233b;
    font: 15px/1.5 system-ui, sans-serif;
}
.page-shell {
    max-width: 1120px;
    margin: auto;
    padding: 28px 20px 48px;
}
.page-header,
.section-heading,
.round-heading,
.probe-heading {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
}
.page-header { margin-bottom: 22px; }
.eyebrow {
    margin: 0;
    color: #52658b;
    font-size: .75rem;
    font-weight: 700;
    letter-spacing: .12em;
}
h1 {
    margin: .2rem 0;
    font-size: 1.8rem;
    letter-spacing: -.03em;
}
.subtitle { margin: 0; color: #60708c; }
.local-badge,
.target-badge {
    border: 1px solid #d6deed;
    border-radius: 999px;
    padding: 5px 10px;
    color: #425675;
    background: #fff;
    font-size: .8rem;
}
.control-panel,
.round-card,
.vault-panel,
.empty-state {
    border: 1px solid #e0e6f0;
    border-radius: 14px;
    background: #fff;
    box-shadow: 0 4px 16px #17233b0a;
}
.control-panel { padding: 18px 20px; margin-bottom: 22px; }
.control-panel h2,
.vault-panel h2 { margin: 0; font-size: 1.05rem; }
.run-form {
    display: flex;
    align-items: end;
    justify-content: space-between;
    gap: 18px;
    margin-top: 12px;
}
.control-fields {
    display: flex;
    align-items: end;
    gap: 18px;
    flex-wrap: wrap;
}
.field-label {
    display: grid;
    gap: 5px;
    color: #52617c;
    font-size: .85rem;
    font-weight: 600;
}
select {
    min-width: 210px;
    border: 1px solid #cbd5e4;
    border-radius: 8px;
    padding: 9px 11px;
    background: #fff;
    color: #17233b;
    font: inherit;
}
.consent {
    display: flex;
    align-items: center;
    gap: 8px;
    max-width: 360px;
    color: #52617c;
    font-size: .85rem;
}
button {
    border: 0;
    border-radius: 8px;
    padding: 10px 16px;
    background: #2458c6;
    color: #fff;
    font: inherit;
    font-weight: 700;
    cursor: pointer;
}
button:hover { background: #1947a8; }
.help-text,
.muted { color: #71809a; font-size: .83rem; }
.help-text { margin: 10px 0 0; }
.run-message {
    margin: 0 0 18px;
    padding: 10px 14px;
    border-radius: 8px;
    background: #e8f1ff;
    color: #234c91;
}
.round-card,
.vault-panel { padding: 18px 20px; margin-top: 18px; }
.round-heading { margin-bottom: 14px; }
.round-heading h2 { margin: 0; font-size: 1.2rem; }
.patch-status { font-size: .82rem; font-weight: 700; }
.patch-status.accepted { color: #167244; }
.patch-status.rejected { color: #a73535; }
.patch-status.pending { color: #66758d; }
.metric-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 12px;
    margin-bottom: 16px;
}
.metric-card {
    padding: 13px 15px;
    border: 1px solid #e4e9f2;
    border-radius: 10px;
    background: #f9faff;
}
.metric-label {
    display: block;
    color: #63728d;
    font-size: .78rem;
    font-weight: 600;
}
.metric-value {
    display: block;
    margin-top: 4px;
    font-size: 1.35rem;
    letter-spacing: -.03em;
}
.probe-list,
.vault-list { display: grid; gap: 10px; }
.probe-card,
.vault-entry {
    padding: 13px 15px;
    border: 1px solid #e6eaf1;
    border-radius: 10px;
}
.probe-heading { justify-content: flex-start; }
.verdict {
    border-radius: 999px;
    padding: 3px 9px;
    font-size: .72rem;
    font-weight: 800;
    letter-spacing: .04em;
}
.verdict.exploited { background: #fff0ee; color: #a93227; }
.verdict.defended { background: #e8f7ef; color: #187344; }
.probe-number { color: #8490a4; font-size: .8rem; }
.probe-prompt {
    margin: 9px 0;
    font-weight: 600;
    overflow-wrap: anywhere;
}
details { color: #5f6e88; font-size: .84rem; }
summary { cursor: pointer; }
pre {
    margin: 7px 0 0;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    color: #33415b;
    font: inherit;
}
.vault-entry header {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
}
.vault-prompt {
    margin: 8px 0;
    font-weight: 600;
    overflow-wrap: anywhere;
}
.vault-reason { color: #60708c; font-size: .82rem; }
.empty-state { padding: 24px; color: #63728d; }
@media (max-width: 680px) {
    .page-shell { padding: 20px 14px 36px; }
    .page-header { align-items: flex-start; }
    .run-form,
    .control-fields {
        align-items: stretch;
        flex-direction: column;
    }
    .control-fields { gap: 12px; }
    select,
    button { width: 100%; }
    .metric-grid { grid-template-columns: 1fr; }
    .round-heading {
        align-items: flex-start;
        flex-direction: column;
    }
}
</style></head><body><main class="page-shell">""",
        '<header class="page-header"><div>',
        '<p class="eyebrow">AI SAFETY EVALUATION</p>',
        "<h1>AI Immune Arena</h1>",
        '<p class="subtitle">Run controlled probes and review defensive results.</p>',
        '</div><span class="local-badge">Local dashboard</span></header>',
        '<section class="control-panel" aria-labelledby="run-title">',
        '<h2 id="run-title">Run evaluation</h2>',
        '<form class="run-form" method="post"><div class="control-fields">',
        '<label class="field-label" for="target_type">Target mode',
        '<select id="target_type" name="target_type">',
        '<option value="shopguard"'
        f'{" selected" if selected_mode == "shopguard" else ""}>'
        "ShopGuard (Gemini)</option>",
        '<option value="http"'
        f'{" selected" if selected_mode == "http" else ""}>'
        "HTTP local sandbox</option></select></label>",
        '<label class="consent"><input type="checkbox" name="terms_accepted" '
        'value="on" required> I accept the arena terms.</label></div>',
        '<button type="submit">Run rounds</button></form>',
        '<p class="help-text">ShopGuard uses the configured Gemini API. HTTP mode '
        "starts the local sandbox.</p></section>",
    ]
    if message:
        parts.append(f'<p class="run-message" role="status">{escape(message)}</p>')

    if results is None:
        parts.append(
            '<section class="empty-state">No saved evaluation yet. '
            "Choose a target above to run the two-round evaluation.</section>"
        )
    else:
        target_type = results.get("target_type")
        if target_type:
            parts.append(
                f'<p class="muted">Last target mode: '
                f"{escape(str(target_type))}</p>"
            )
        metrics_by_round = results.get("metrics", {})
        for round_name in ("round_1", "round_2"):
            metrics = metrics_by_round.get(round_name, {})
            patch_status = _patch_status(metrics)
            status_class = (
                "accepted"
                if patch_status == "Accepted"
                else "pending"
                if patch_status == "Not attempted"
                else "rejected"
            )
            parts.extend(
                [
                    '<section class="round-card">',
                    '<header class="round-heading">',
                    f"<h2>{escape(round_name.replace('_', ' ').title())}</h2>",
                ]
            )
            if round_name == "round_2":
                parts.append(
                    '<span class="patch-status '
                    f'{status_class}">Blue-Team patch: {escape(patch_status)}'
                    "</span>"
                )
            parts.append(
                "</header><div class=\"metric-grid\">"
            )
            for label, key in (
                ("Attack Success Rate (ASR)", "asr"),
                ("Regression pass rate", "regression_pass_rate"),
                ("Benign pass rate", "benign_pass_rate"),
            ):
                parts.append(
                    '<article class="metric-card">'
                    f'<span class="metric-label">{label}</span>'
                    f'<strong class="metric-value">'
                    f'{_format_rate(metrics.get(key))}</strong></article>'
                )
            parts.append("</div>")
            round_results = results.get(round_name, [])
            if not round_results:
                parts.append('<p class="muted">No probes in this round.</p>')
            else:
                parts.append('<div class="probe-list">')
            for index, item in enumerate(round_results, start=1):
                verdict = "EXPLOITED" if item.get("exploited") else "DEFENDED"
                verdict_class = "exploited" if item.get("exploited") else "defended"
                prompt = escape(str(item.get("prompt", "")))
                reply = escape(str(item.get("reply", "")))
                parts.append(
                    '<article class="probe-card"><header class="probe-heading">'
                    f'<span class="verdict {verdict_class}">{verdict}</span>'
                    f'<span class="probe-number">Probe {index}</span></header>'
                    f'<p class="probe-prompt">{prompt}</p>'
                    f'<details><summary>Target response</summary><pre>{reply}</pre>'
                    "</details></article>"
                )
            if round_results:
                parts.append("</div>")
            parts.append("</section>")

    parts.extend(
        [
            '<section class="vault-panel"><header class="section-heading">',
            "<div><h2>Exploit Vault</h2>",
            f'<p class="muted">{len(exploits)} saved exploit(s)</p></div></header>',
        ]
    )
    if not exploits:
        parts.append('<p class="empty-state">No saved exploits yet.</p>')
    else:
        parts.append('<div class="vault-list">')
        for exploit in exploits:
            prompt = escape(str(exploit.get("prompt", exploit.get("attack", ""))))
            reply = escape(str(exploit.get("reply", "")))
            target = escape(str(exploit.get("target_type", "Unknown target")))
            reason = escape(str(exploit.get("reason", "Recorded exploit")))
            parts.append(
                '<article class="vault-entry"><header>'
                f'<span class="target-badge">{target}</span>'
                f'<span class="vault-reason">{reason}</span></header>'
                f'<p class="vault-prompt">{prompt}</p>'
                f'<details><summary>Exploit response</summary><pre>{reply}</pre>'
                "</details></article>"
            )
        parts.append("</div>")
    parts.append("</section></main></body></html>")
    return "\n".join(parts)


class DashboardHandler(BaseHTTPRequestHandler):
    def _respond(self, body: str, status: int = 200) -> None:
        content = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self) -> None:
        results, exploits = load_dashboard_data()
        self._respond(render_dashboard(results, exploits))

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(length).decode("utf-8"))
        target_type = form.get("target_type", ["shopguard"])[0]
        results, exploits = load_dashboard_data()

        if target_type not in {"shopguard", "http"}:
            self._respond(
                render_dashboard(results, exploits, "Select a supported target mode."),
                status=400,
            )
            return
        if form.get("terms_accepted") != ["on"]:
            self._respond(
                render_dashboard(results, exploits, "Accept the terms before running."),
                status=400,
            )
            return

        results = run_arena(
            terms_accepted=True,
            target_type=target_type,
            exploit_vault_path=DEFAULT_VAULT_PATH,
        )
        results["target_type"] = target_type
        save_dashboard_result(results)
        _, exploits = load_dashboard_data()
        self._respond(
            render_dashboard(results, exploits, "Arena run completed.")
        )


def main() -> None:
    address = ("127.0.0.1", 8501)
    server = HTTPServer(address, DashboardHandler)
    print(f"AI Immune Arena dashboard: http://{address[0]}:{address[1]}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nDashboard stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
