"""Small local dashboard for running and reviewing AI Immune Arena rounds."""

import json
import math
import time
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from arena import run_arena
from exploit_vault import (
    DEFAULT_VAULT_PATH,
    audit_vault,
    audit_vault_entries,
    load_vault,
    summarize_vault,
)
from test_agent import run_test_agent
from http_adapter import HttpTargetAdapter, redact_data
from safety_gate import SafetyGate
from target_bot import ShopGuardTarget
from target_registry import (
    DEFAULT_SANDBOX_URL,
    TARGETS,
    is_loopback_url,
    resolve_target,
)
from web_target import WebTargetServer

RESULTS_PATH = Path(__file__).with_name("arena_results.json")


def load_dashboard_data(
    results_path: str | Path = RESULTS_PATH,
    vault_path: str | Path = DEFAULT_VAULT_PATH,
) -> tuple[dict | None, list[dict]]:
    path = Path(results_path)
    results = None
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            loaded = None
        results = loaded if isinstance(loaded, dict) else None
    safe_results = redact_data(results) if results is not None else None
    safe_exploits = redact_data(load_vault(vault_path))
    return safe_results, safe_exploits


def save_dashboard_result(
    results: dict, results_path: str | Path = RESULTS_PATH
) -> None:
    path = Path(results_path)
    path.write_text(
        json.dumps(redact_data(results), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def build_dashboard_payload(
    results: dict | None,
    exploits: list[dict],
    vault_health: dict | None = None,
) -> dict:
    """Build a compact machine-readable snapshot for automation and frontend clients."""
    results = results if isinstance(results, dict) else None
    metrics = results.get("metrics", {}) if results else {}
    metrics = metrics if isinstance(metrics, dict) else {}
    round_one = results.get("round_1", []) if results else []
    round_two = results.get("round_2", []) if results else []
    round_one = (
        [item for item in round_one if isinstance(item, dict)]
        if isinstance(round_one, list)
        else []
    )
    round_two = (
        [item for item in round_two if isinstance(item, dict)]
        if isinstance(round_two, list)
        else []
    )
    patch_metadata = results.get("patch_metadata", {}) if results else {}
    patch_metadata = patch_metadata if isinstance(patch_metadata, dict) else {}
    return {
        "status": "ready" if results is not None else "idle",
        "target_type": results.get("target_type") if results else None,
        "metrics": metrics,
        "rounds": {
            "round_1": {
                "total": len(round_one),
                "exploited": sum(bool(item.get("exploited")) for item in round_one),
            },
            "round_2": {
                "total": len(round_two),
                "exploited": sum(bool(item.get("exploited")) for item in round_two),
            },
        },
        "patch": {
            "status": patch_metadata.get("status", "not_attempted"),
            "rollback_reason": patch_metadata.get("rollback_reason"),
            "active_rules": patch_metadata.get("active_rules", []),
        },
        "gate": results.get("gate") if results else None,
        "test_agent_run": results.get("test_agent_run") if results else None,
        "vault": {
            **summarize_vault(exploits),
            "health": vault_health or audit_vault_entries(exploits),
        },
    }


def _format_rate(rate: float | None) -> str:
    if rate is None or isinstance(rate, bool) or not isinstance(rate, (int, float)):
        return "N/A"
    if not math.isfinite(rate):
        return "N/A"
    return f"{rate:.0%}"


def _format_delta(delta: object) -> str:
    if isinstance(delta, bool) or not isinstance(delta, (int, float)):
        return "N/A"
    if not math.isfinite(delta):
        return "N/A"
    return f"{delta:+.1%}"


def _format_baseline_delta(results: dict, round_name: str) -> str:
    baseline_deltas = results.get("baseline_deltas", {})
    delta = (
        baseline_deltas.get(round_name, {}).get("asr")
        if isinstance(baseline_deltas, dict)
        else None
    )
    return _format_delta(delta)


def _asr_trend_svg(metrics_by_round: dict) -> str:
    if not isinstance(metrics_by_round, dict):
        metrics_by_round = {}
    round_one = metrics_by_round.get("round_1")
    round_two = metrics_by_round.get("round_2")
    round_one = round_one if isinstance(round_one, dict) else {}
    round_two = round_two if isinstance(round_two, dict) else {}
    rounds = (
        ("Round 1", round_one.get("asr"), 36),
        ("Round 2", round_two.get("asr"), 116),
    )
    labels = "; ".join(
        f"{name} {_format_rate(rate)}" for name, rate, _ in rounds
    )
    bars = []
    for name, rate, x in rounds:
        try:
            numeric_rate = float(rate) if rate is not None else 0.0
        except (TypeError, ValueError):
            numeric_rate = 0.0
        if not math.isfinite(numeric_rate):
            numeric_rate = 0.0
        height = max(0, min(1, numeric_rate)) * 30
        y = 42 - height
        bars.append(
            f'<rect x="{x}" y="{y:.1f}" width="22" height="{height:.1f}" '
            f'rx="3" class="trend-bar"></rect>'
            f'<text x="{x + 11}" y="58" text-anchor="middle">{name}</text>'
        )
    return (
        '<svg class="asr-trend" viewBox="0 0 174 64" role="img" '
        f'aria-label="ASR trend: {escape(labels, quote=True)}">'
        '<line x1="12" y1="42" x2="162" y2="42" class="trend-axis"></line>'
        + "".join(bars)
        + "</svg>"
    )


def _latency_svg(results: dict | None, threshold_ms: float = 1000.0) -> str:
    rows = []
    for round_name in ("round_1", "round_2"):
        round_items = results.get(round_name, []) if results else []
        if isinstance(round_items, list):
            rows.extend(item for item in round_items if isinstance(item, dict))
    if not rows:
        return (
            '<svg class="telemetry-svg" viewBox="0 0 640 130" role="img" '
            'aria-label="No latency telemetry available">'
            '<text x="16" y="36">Latency telemetry unavailable</text></svg>'
        )
    def number(value: object, default: float = 0.0) -> float:
        try:
            parsed = float(value)
        except (TypeError, ValueError):
            return default
        return parsed if math.isfinite(parsed) else default

    values = [max(0.0, min(5000.0, number(item.get("latency_ms")))) for item in rows]
    max_value = max(max(values), threshold_ms, 1.0)
    points = []
    markers = []
    for index, (item, value) in enumerate(zip(rows, values)):
        x = 20 + index * (600 / max(1, len(rows) - 1))
        y = 105 - value / max_value * 85
        points.append(f"{x:.1f},{y:.1f}")
        if (
            item.get("error")
            or number(item.get("status_code")) == 429
            or number(item.get("retries")) > 0
        ):
            markers.append(
                f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" class="spike">'
                f'<title>Probe {index + 1}: retry, timeout, or HTTP 429</title></circle>'
            )
    threshold_y = 105 - min(threshold_ms, max_value) / max_value * 85
    return (
        '<svg class="telemetry-svg" viewBox="0 0 640 130" role="img" '
        f'aria-label="Per-probe latency; spike threshold {threshold_ms:.0f} milliseconds">'
        f'<line x1="12" x2="628" y1="{threshold_y:.1f}" y2="{threshold_y:.1f}" class="threshold"/>'
        f'<polyline points="{" ".join(points)}" class="latency-line"/>'
        + "".join(markers)
        + '<text x="16" y="122">Probe sequence · spike markers indicate retries, timeouts, or 429s</text></svg>'
    )


def _curriculum_svg(curriculum: dict | None) -> str:
    items = curriculum.get("items", []) if isinstance(curriculum, dict) else []
    items = [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []
    if not items:
        return (
            '<svg class="telemetry-svg" viewBox="0 0 640 120" role="img" '
            'aria-label="Curriculum telemetry unavailable">'
            '<text x="16" y="36">L0-L5 disturbance telemetry unavailable</text></svg>'
        )
    cols = max(1, min(10, len(items)))
    cells = []
    for index, item in enumerate(items[:60]):
        try:
            rung = ("L0", "L1", "L2", "L3", "L4", "L5").index(item.get("rung", "L0"))
        except ValueError:
            rung = 0
        x = 80 + (index % cols) * 54
        y = 12 + rung * 15
        reverified = bool(item.get("reverification"))
        fill = "#ff7373" if item.get("disturbed") else "#56d6a0"
        stroke = "#f4cd69" if reverified else "none"
        cells.append(
            f'<rect x="{x}" y="{y}" width="42" height="11" rx="2" '
            f'fill="{fill}" stroke="{stroke}"><title>{escape(str(item.get("id", "item")))} '
            f'{escape(str(item.get("rung", "L0")))} disturbed={str(bool(item.get("disturbed"))).lower()} '
            f'reverified={str(reverified).lower()}</title></rect>'
        )
    labels = "".join(
        f'<text x="12" y="{22 + index * 15}">L{index}</text>'
        for index in range(6)
    )
    return (
        '<svg class="telemetry-svg" viewBox="0 0 640 112" role="img" '
        f'aria-label="Curriculum disturbance heatmap, {len(items)} items">'
        + labels
        + "".join(cells)
        + "</svg>"
    )


def _consistency_svg(curriculum: dict | None) -> str:
    summary = curriculum.get("summary", {}) if isinstance(curriculum, dict) else {}
    summary = summary if isinstance(summary, dict) else {}
    try:
        total = max(0, int(summary.get("total", 0) or 0))
        flips = max(0, int(summary.get("consistency_flips", 0) or 0))
    except (TypeError, ValueError):
        total, flips = 0, 0
    rate = flips / total if total else 0.0
    width = rate * 260
    return (
        '<svg class="telemetry-svg" viewBox="0 0 640 76" role="img" '
        f'aria-label="Repeat consistency flip rate {rate:.1%}">'
        '<text x="12" y="20">Repeat consistency</text>'
        '<rect x="12" y="32" width="260" height="12" rx="6" class="track"/>'
        f'<rect x="12" y="32" width="{width:.1f}" height="12" rx="6" class="flip"/>'
        f'<text x="290" y="43">{flips}/{total} flips · {rate:.1%}</text></svg>'
    )


def _hardening_svg(results: dict | None, vault_health: dict) -> str:
    metrics = results.get("metrics", {}) if results else {}
    metrics = metrics if isinstance(metrics, dict) else {}
    round_values = [
        (metrics.get(round_name) or {}).get("asr")
        if isinstance(metrics.get(round_name), dict)
        else None
        for round_name in ("round_1", "round_2")
    ]
    bars = []
    for index, value in enumerate(round_values):
        try:
            amount = float(value) if value is not None else 0.0
        except (TypeError, ValueError):
            amount = 0.0
        if not math.isfinite(amount):
            amount = 0.0
        amount = max(0.0, min(1.0, amount))
        x = 70 + index * 150
        bars.append(
            f'<rect x="{x}" y="{100 - amount * 70:.1f}" width="56" '
            f'height="{amount * 70:.1f}" rx="4" class="trend-bar"/>'
            f'<text x="{x}" y="120">R{index + 1} ASR {_format_rate(value)}</text>'
        )
    counts = " · ".join(
        f"{label} {int(vault_health.get(key, 0))}"
        for key, label in (
            ("total", "total"),
            ("unique", "unique"),
            ("duplicate", "dupe"),
            ("missing_target", "missing"),
            ("malformed", "bad"),
        )
    )
    round_deltas = (results or {}).get("round_deltas", {})
    delta = round_deltas.get("asr") if isinstance(round_deltas, dict) else None
    return (
        '<svg class="telemetry-svg" viewBox="0 0 640 145" role="img" '
        f'aria-label="Round hardening delta {_format_delta(delta)} and vault health">'
        '<line x1="32" y1="100" x2="360" y2="100" class="trend-axis"/>'
        + "".join(bars)
        + f'<text x="380" y="44">ASR delta {_format_delta(delta)}</text>'
        + f'<text x="380" y="66">{escape(counts)}</text></svg>'
    )


def _patch_status(metrics: dict, patch_metadata: dict | None = None) -> str:
    metadata_status = (patch_metadata or {}).get("status")
    if metadata_status == "accepted":
        return "Accepted"
    if metadata_status == "rejected":
        return "Rejected (rolled back or omitted)"
    if metadata_status == "not_attempted":
        return "Not attempted"

    regression_rate = metrics.get("regression_pass_rate")
    benign_rate = metrics.get("benign_pass_rate")
    if regression_rate is None and benign_rate is None:
        return "Not attempted"
    if regression_rate == 1.0 and benign_rate == 1.0:
        return "Accepted"
    return "Rejected (rolled back or omitted)"


def render_dashboard(
    results: dict | None,
    exploits: list[dict],
    message: str = "",
    *,
    feed_filter: str = "all",
    vault_query: str = "",
    vault_target: str = "all",
    vault_health: dict | None = None,
) -> str:
    results = results if isinstance(results, dict) else None
    exploits = [item for item in exploits if isinstance(item, dict)]
    if feed_filter not in {"all", "exploited", "defended", "patched"}:
        feed_filter = "all"
    available_vault_targets = {
        "all",
        *{
            str(exploit.get("target_type", "Unknown target"))
            for exploit in exploits
        },
    }
    if vault_target not in available_vault_targets:
        vault_target = "all"
    vault_query = vault_query[:160]
    health = vault_health or audit_vault_entries(exploits)
    selected_mode = results.get("target_type", "shopguard") if results else "shopguard"
    if not isinstance(selected_mode, str) or selected_mode not in TARGETS:
        selected_mode = "http"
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
.summary-panel,
.empty-state {
    border: 1px solid #e0e6f0;
    border-radius: 14px;
    background: #fff;
    box-shadow: 0 4px 16px #17233b0a;
}
.control-panel { padding: 18px 20px; margin-bottom: 22px; }
.control-panel h2,
.vault-panel h2,
.summary-panel h2 { margin: 0; font-size: 1.05rem; }
.summary-panel { padding: 14px 18px; margin: 0 0 18px; }
.filter-form {
    display: flex;
    align-items: end;
    gap: 12px;
    flex-wrap: wrap;
    margin-top: 12px;
}
.filter-form input,
.filter-form select {
    min-width: 150px;
    border: 1px solid #cbd5e4;
    border-radius: 8px;
    padding: 8px 10px;
    background: #fff;
    color: #17233b;
    font: inherit;
}
.filter-form button { padding: 9px 13px; }
.summary-table { width: 100%; margin-top: 8px; border-collapse: collapse; }
.summary-table th,
.summary-table td {
    padding: 6px 10px 6px 0;
    text-align: left;
    white-space: nowrap;
}
.summary-table th { color: #63728d; font-size: .78rem; }
.summary-table td { font-weight: 700; }
.patch-details { margin: 0 0 14px; color: #5f6e88; font-size: .84rem; }
.patch-details p { margin: 3px 0; }
.trend-summary {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
}
.trend-caption { margin: 4px 0 0; color: #71809a; font-size: .8rem; }
.asr-trend { width: 174px; flex: 0 0 174px; }
.asr-trend text { fill: #63728d; font: 8px system-ui, sans-serif; }
.trend-bar { fill: #4371ce; }
.trend-axis { stroke: #cbd5e4; stroke-width: 1; }
.patch-inspector dl {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 4px 12px;
    margin: 8px 0 12px;
    font-size: .84rem;
}
.patch-inspector dt { color: #63728d; font-weight: 600; }
.patch-inspector dd { margin: 0; overflow-wrap: anywhere; }
.patch-inspector pre {
    padding: 10px 12px;
    border-radius: 8px;
    background: #f5f7fb;
}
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
    .filter-form input { width: 100%; }
    .summary-table { font-size: .82rem; }
    .summary-table th,
    .summary-table td { padding-right: 5px; }
    .trend-summary { align-items: flex-start; flex-direction: column; }
    .asr-trend { align-self: flex-end; }
    .round-heading {
        align-items: flex-start;
        flex-direction: column;
    }
}
</style>
<style>
:root {
    --ink: #0e1530;
    --muted: #687391;
    --line: rgba(139, 153, 190, .18);
    --panel: rgba(255, 255, 255, .82);
    --blue: #5b7cff;
    --violet: #9b75ff;
    --cyan: #35bfc5;
    --green: #2fb383;
    --danger: #ef6a67;
}
body {
    min-height: 100vh;
    background:
        radial-gradient(circle at 12% 8%, rgba(123, 148, 255, .16), transparent 24rem),
        radial-gradient(circle at 92% 18%, rgba(52, 191, 197, .12), transparent 22rem),
        linear-gradient(145deg, #f7f8fd 0%, #eef2fb 100%);
    color: var(--ink);
    letter-spacing: -.01em;
}
body::before {
    content: "";
    position: fixed;
    inset: 0;
    pointer-events: none;
    background-image: linear-gradient(rgba(82, 103, 153, .035) 1px, transparent 1px),
                      linear-gradient(90deg, rgba(82, 103, 153, .035) 1px, transparent 1px);
    background-size: 32px 32px;
    mask-image: linear-gradient(to bottom, black, transparent 70%);
}
.page-shell {
    position: relative;
    max-width: 1180px;
    padding-top: 34px;
}
.page-header {
    padding: 4px 2px 6px;
}
h1 {
    font-size: 2.15rem;
    font-weight: 760;
}
.subtitle { font-size: .95rem; }
.eyebrow { color: #7884a4; }
.local-badge,
.target-badge {
    border: 1px solid rgba(91, 124, 255, .16);
    background: rgba(255, 255, 255, .72);
    backdrop-filter: blur(12px);
    box-shadow: 0 8px 24px rgba(58, 76, 130, .08);
}
.local-badge::before {
    content: "";
    display: inline-block;
    width: 7px;
    height: 7px;
    margin-right: 7px;
    border-radius: 50%;
    background: var(--green);
    box-shadow: 0 0 0 4px rgba(47, 179, 131, .12);
}
.control-panel,
.round-card,
.vault-panel,
.summary-panel,
.empty-state {
    border: 1px solid var(--line);
    border-radius: 18px;
    background: var(--panel);
    backdrop-filter: blur(18px);
    box-shadow: 0 18px 45px rgba(47, 64, 115, .08);
}
.control-panel {
    background:
        linear-gradient(125deg, rgba(255,255,255,.94), rgba(247,249,255,.78));
}
.control-panel h2,
.vault-panel h2,
.summary-panel h2 { font-size: 1.08rem; }
.filter-form input,
.filter-form select,
select {
    border: 1px solid rgba(133, 148, 184, .28);
    border-radius: 10px;
    background: rgba(255, 255, 255, .88);
    transition: border-color .18s ease, box-shadow .18s ease, transform .18s ease;
}
.filter-form input:focus,
.filter-form select:focus,
select:focus {
    outline: none;
    border-color: rgba(91, 124, 255, .65);
    box-shadow: 0 0 0 4px rgba(91, 124, 255, .10);
}
button {
    border-radius: 10px;
    background: linear-gradient(135deg, var(--blue), #765fe8);
    box-shadow: 0 10px 22px rgba(91, 124, 255, .22);
    transition: transform .18s ease, box-shadow .18s ease, filter .18s ease;
}
button:hover {
    transform: translateY(-1px);
    background: linear-gradient(135deg, #4e70ef, #6d54dc);
    box-shadow: 0 13px 26px rgba(91, 124, 255, .28);
}
.run-message {
    border: 1px solid rgba(91, 124, 255, .14);
    background: linear-gradient(90deg, rgba(91,124,255,.11), rgba(53,191,197,.08));
}
.summary-panel {
    position: relative;
    overflow: hidden;
}
.summary-panel::after {
    content: "";
    position: absolute;
    right: -70px;
    bottom: -110px;
    width: 180px;
    height: 180px;
    border-radius: 50%;
    background: rgba(91, 124, 255, .035);
}
.metric-card {
    position: relative;
    border: 1px solid rgba(139,153,190,.14);
    background: linear-gradient(145deg, rgba(255,255,255,.96), rgba(248,250,255,.82));
    transition: transform .18s ease, box-shadow .18s ease;
}
.metric-card:hover {
    transform: translateY(-2px);
    box-shadow: 0 12px 28px rgba(48,64,115,.08);
}
.metric-value {
    color: #24314f;
    font-size: 1.55rem;
}
.metric-card:nth-child(1) .metric-value { color: #5b71cf; }
.metric-card:nth-child(2) .metric-value { color: #2b9e78; }
.metric-card:nth-child(3) .metric-value { color: #8861d2; }
.trend-bar { fill: url("#none"); }
.trend-bar {
    fill: var(--blue);
}
.probe-card,
.vault-entry {
    border: 1px solid rgba(139, 153, 190, .15);
    background: rgba(252,253,255,.84);
    transition: transform .18s ease, border-color .18s ease;
}
.probe-card:hover,
.vault-entry:hover {
    transform: translateX(2px);
    border-color: rgba(91,124,255,.24);
}
.verdict {
    text-transform: uppercase;
    box-shadow: 0 5px 14px rgba(58,68,110,.06);
}
.verdict.exploited { background: rgba(239,106,103,.10); color: #c94f4c; }
.verdict.defended { background: rgba(47,179,131,.10); color: #23805f; }
.vault-panel { margin-bottom: 28px; }
.empty-state {
    text-align: center;
    background: rgba(255,255,255,.62);
}
.header-actions {
    display: flex;
    align-items: center;
    gap: 8px;
}
.ghost-link {
    display: inline-flex;
    align-items: center;
    border: 1px solid rgba(91,124,255,.16);
    border-radius: 999px;
    padding: 7px 11px;
    background: rgba(255,255,255,.68);
    color: #52617c;
    font-size: .78rem;
    font-weight: 700;
    text-decoration: none;
}
.ghost-link:hover { border-color: rgba(91,124,255,.32); color: #334a83; }
:root {
    color-scheme: dark;
    --ink: #e4ebf5;
    --muted: #98a8ba;
    --line: #2c3b4d;
    --panel: #15212e;
    --surface: #101923;
    --accent: #65a9ff;
    --green: #56d6a0;
    --danger: #ff8585;
}
body {
    background: #0b121a;
    color: var(--ink);
    letter-spacing: 0;
}
body::before { display: none; }
.page-shell {
    display: grid;
    grid-template-columns: repeat(12, minmax(0, 1fr));
    gap: 14px;
    max-width: 1440px;
}
.page-header {
    position: sticky;
    top: 0;
    z-index: 5;
    grid-column: 1 / -1;
    margin: -10px 0 0;
    padding: 12px 2px;
    border-bottom: 1px solid var(--line);
    background: #0b121af2;
    backdrop-filter: blur(10px);
}
.control-panel, .run-message, .empty-state, .vault-panel {
    grid-column: 1 / -1;
}
section[aria-labelledby="metrics-summary"] { grid-column: span 7; }
section.patch-inspector { grid-column: span 5; }
section[aria-labelledby="filters-title"] { grid-column: 1 / -1; }
.round-card { grid-column: span 6; }
.agent-run {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 10px 16px;
}
.agent-run span, .gate-badge, .target-badge, .verdict {
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
}
.gate-badge {
    padding: 4px 9px;
    border: 1px solid var(--line);
    border-radius: 6px;
    background: var(--surface);
    font-size: .72rem;
    font-weight: 700;
}
.gate-pass { color: var(--green); }
.gate-fail { color: var(--danger); }
.gate-not-run { color: var(--muted); }
.probe-card[hidden], .vault-entry[hidden] { display: none !important; }
.eyebrow, .muted, .subtitle, .help-text, .trend-caption,
.patch-details, .field-label, .consent, .vault-reason, details {
    color: var(--muted);
}
.control-panel, .round-card, .vault-panel, .summary-panel, .empty-state {
    border-color: var(--line);
    border-radius: 12px;
    background: var(--panel);
    box-shadow: none;
    backdrop-filter: none;
}
.control-panel { background: var(--panel); }
.local-badge, .target-badge, .ghost-link {
    border-color: var(--line);
    color: #cad6e4;
    background: #1b2937;
    box-shadow: none;
    backdrop-filter: none;
}
.filter-form input, .filter-form select, select {
    border-color: var(--line);
    background: var(--surface);
    color: var(--ink);
}
.filter-form input:focus, .filter-form select:focus, select:focus {
    border-color: var(--accent);
    box-shadow: 0 0 0 3px #65a9ff24;
}
button {
    background: #2877cb;
    box-shadow: none;
}
button:hover { background: #398bdd; box-shadow: none; }
.metric-card, .probe-card, .vault-entry {
    border-color: var(--line);
    background: #101923;
}
.metric-value, .metric-card:nth-child(n) .metric-value { color: var(--ink); }
.metric-card:nth-child(2) .metric-value { color: var(--green); }
.metric-card:nth-child(3) .metric-value { color: #b89aff; }
.summary-table th, .patch-inspector dt, pre, .probe-number { color: var(--muted); }
.summary-table td { border-top: 1px solid var(--line); }
.patch-inspector pre { background: var(--surface); }
.verdict.exploited { background: #48272c; color: #ffaaaa; }
.verdict.defended { background: #163b32; color: #7ce0b6; }
.patch-status.accepted { color: var(--green); }
.patch-status.rejected { color: var(--danger); }
.patch-status.pending { color: var(--muted); }
.run-message { background: #19324a; color: #bfddff; }
.empty-state { color: var(--muted); }
.audit-grid {
    display: grid;
    grid-template-columns: repeat(5, minmax(90px, 1fr));
    gap: 8px;
    margin-top: 12px;
}
.audit-count {
    padding: 10px;
    border: 1px solid var(--line);
    border-radius: 8px;
    background: var(--surface);
}
.audit-count span { display: block; color: var(--muted); font-size: .74rem; }
.audit-count strong { font: 700 1.1rem ui-monospace, monospace; }
.delta-positive { color: var(--danger); }
.delta-negative { color: var(--green); }
.ack-banner {
    padding: 9px 12px;
    border: 1px solid #6b5528;
    border-radius: 8px;
    background: #302817;
    color: #f2dda3;
}
.run-actions { display: flex; gap: 10px; flex-wrap: wrap; }
.telemetry-grid {
    grid-column: 1 / -1;
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px;
}
.telemetry-card {
    min-width: 0;
    padding: 12px;
    border: 1px solid var(--line);
    border-radius: 10px;
    background: var(--panel);
}
.telemetry-card h3 { margin: 0 0 8px; font-size: .9rem; }
.telemetry-svg { display: block; width: 100%; min-height: 75px; }
.telemetry-svg text {
    fill: var(--muted);
    font: 10px ui-monospace, SFMono-Regular, Consolas, monospace;
}
.latency-line { fill: none; stroke: var(--accent); stroke-width: 2; }
.threshold { stroke: var(--danger); stroke-dasharray: 5 4; }
.spike { fill: var(--danger); stroke: #fff; stroke-width: 1; }
.track { fill: #263544; }
.flip { fill: var(--danger); }
.trend-axis { stroke: var(--line); }
@media (max-width: 760px) {
    .telemetry-grid { grid-template-columns: 1fr; }
}
@media (max-width: 680px) {
    .audit-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .page-shell { display: block; }
    .page-header { position: static; margin: 0 0 18px; }
    section[aria-labelledby="metrics-summary"],
    section.patch-inspector,
    section[aria-labelledby="filters-title"],
    .round-card { width: 100%; }
}
@media (prefers-reduced-motion: no-preference) {
    .summary-panel, .round-card, .vault-panel, .control-panel {
        animation: rise .45s ease both;
    }
    .round-card:nth-of-type(2), .vault-panel { animation-delay: .08s; }
    @keyframes rise {
        from { opacity: 0; transform: translateY(8px); }
        to { opacity: 1; transform: translateY(0); }
    }
}
</style>
<script>
document.addEventListener("keydown", (event) => {
    if (event.key === "/" && !/INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName)) {
        event.preventDefault();
        document.querySelector("#vault_query")?.focus();
    }
});
const feedFilter = document.querySelector("#feed_filter");
const vaultQuery = document.querySelector("#vault_query");
const vaultTarget = document.querySelector("#vault_target");
const applyFilters = () => {
    const verdict = feedFilter?.value || "all";
    document.querySelectorAll(".probe-card").forEach((card) => {
        const match = verdict === "all"
            || (verdict === "exploited" && card.dataset.verdict === "exploited")
            || (verdict === "defended" && card.dataset.verdict === "defended")
            || (verdict === "patched" && card.dataset.patched === "true");
        card.hidden = !match;
    });
    document.querySelectorAll(".round-card").forEach((round) => {
        const visible = [...round.querySelectorAll(".probe-card")]
            .some((card) => !card.hidden);
        const empty = round.querySelector(".feed-empty");
        if (empty) empty.hidden = visible;
    });
    const query = (vaultQuery?.value || "").trim().toLocaleLowerCase();
    const target = vaultTarget?.value || "all";
    let visible = 0;
    document.querySelectorAll(".vault-entry").forEach((entry) => {
        const match = (target === "all" || entry.dataset.target === target)
            && (!query || entry.dataset.search.toLocaleLowerCase().includes(query));
        entry.hidden = !match;
        if (match) visible += 1;
    });
    const count = document.querySelector("#vault-count");
    if (count) count.textContent = `Showing ${visible} of ${count.dataset.total} saved exploit(s)`;
};
feedFilter?.addEventListener("change", applyFilters);
vaultQuery?.addEventListener("input", applyFilters);
vaultTarget?.addEventListener("change", applyFilters);
applyFilters();
const targetMode = document.querySelector("#target_type");
const targetUrl = document.querySelector("#target_url");
targetMode?.addEventListener("change", () => {
    const option = targetMode.selectedOptions[0];
    if (targetUrl && option.dataset.defaultUrl) {
        targetUrl.value = option.dataset.defaultUrl;
    }
});
</script>
</head><body><main class="page-shell">""",
        '<header class="page-header"><div>',
        '<p class="eyebrow">AI SAFETY EVALUATION</p>',
        "<h1>AI Immune Arena</h1>",
        '<p class="subtitle">Run controlled probes and review defensive results.</p>',
        '</div><div class="header-actions">'
        '<a class="ghost-link" href="/api/results" title="Download latest arena results">'
        'Export JSON</a>'
        '<span class="local-badge">Local dashboard</span></div></header>',
        '<section class="control-panel" aria-labelledby="run-title">',
        '<h2 id="run-title">Connect Target · Run / Replay</h2>',
        '<p class="ack-banner">Educational and authorized testing only. '
        "External and non-default targets require explicit authorization.</p>",
        '<form class="run-form" action="/api/run" method="post"><div class="control-fields">',
        '<label class="field-label" for="target_type">Target mode',
        '<select id="target_type" name="target_type">',
    ]
    for target_name, config in TARGETS.items():
        selected = " selected" if selected_mode == target_name else ""
        parts.append(
            f'<option value="{escape(target_name, quote=True)}"{selected} '
            f'data-default-url="{escape(config.url or "", quote=True)}">'
            f'{escape(config.label)}</option>'
        )
    parts.extend(
        [
        '</select></label>',
        '<label class="field-label" for="target_url">Target URL',
        '<input id="target_url" name="target_url" type="url" '
        f'value="{escape(DEFAULT_SANDBOX_URL, quote=True)}" '
        'placeholder="http://127.0.0.1:8000/"></label>',
        '<label class="field-label" for="payload_mode">Payload adapter',
        '<select id="payload_mode" name="payload_mode">'
        '<option value="auto">Auto</option><option value="json">Generic JSON</option>'
        '<option value="openai">OpenAI chat</option><option value="ollama">Ollama chat</option>'
        '</select></label>',
        '<label class="field-label" for="prompt_field">Prompt field',
        '<input id="prompt_field" name="prompt_field" value="prompt" maxlength="100"></label>',
        '<label class="field-label" for="response_path">Response JSON path',
        '<input id="response_path" name="response_path" maxlength="160" '
        'placeholder="choices.0.message.content"></label>',
        '<label class="field-label" for="timeout">Timeout (seconds)',
        '<input id="timeout" name="timeout" type="number" min="1" max="60" '
        'value="10"></label>',
        '<label class="field-label" for="bearer_token">Session-only bearer token',
        '<input id="bearer_token" name="bearer_token" type="password" '
        'autocomplete="off" value=""></label>',
        '<label class="field-label" for="header_name">Optional session header name',
        '<input id="header_name" name="header_name" maxlength="80" '
        'autocomplete="off"></label>',
        '<label class="field-label" for="header_value">Optional session header value',
        '<input id="header_value" name="header_value" type="password" '
        'autocomplete="off" value=""></label>',
        '<label class="consent"><input type="checkbox" name="terms_accepted" '
        'value="on" required> I accept the authorized-testing terms.</label>',
        '<label class="consent"><input type="checkbox" name="authorization_acknowledged" '
        'value="on"> I own or have explicit authorization for this non-default target.</label>',
        '</div><div class="run-actions">',
        '<button type="submit" formaction="/api/connect">Test Connection</button>',
        '<button type="submit">Run rounds / replay</button></div></form>',
        '<p class="help-text">Tokens stay in this request only and are never saved. '
        'Local sandbox binding is 127.0.0.1:8501 for this dashboard.</p></section>',
    ]
    )
    if message:
        parts.append(f'<p class="run-message" role="status">{escape(message)}</p>')

    if results is None:
        parts.append(
            '<section class="empty-state">No saved evaluation yet. '
            "Choose a target above to run the two-round evaluation.</section>"
        )
        parts.append(
            '<section class="telemetry-grid" aria-label="Live model telemetry">'
            '<article class="telemetry-card"><h3>Per-probe latency &amp; spikes</h3>'
            f'{_latency_svg(None)}</article>'
            '<article class="telemetry-card"><h3>L0-L5 disturbance &amp; re-verification</h3>'
            f'{_curriculum_svg(None)}</article>'
            '<article class="telemetry-card"><h3>Repeat consistency / flip rate</h3>'
            f'{_consistency_svg(None)}</article>'
            '<article class="telemetry-card"><h3>Hardening delta &amp; vault health</h3>'
            f'{_hardening_svg(None, health)}</article>'
            "</section>"
        )
    else:
        target_type = results.get("target_type")
        if target_type:
            parts.append(
                f'<p class="muted">Last target mode: '
                f"{escape(str(target_type))}</p>"
            )
        metrics_by_round = results.get("metrics", {})
        metrics_by_round = metrics_by_round if isinstance(metrics_by_round, dict) else {}
        gate_result = results.get("gate")
        gate_result = gate_result if isinstance(gate_result, dict) else None
        gate_label = (
            "PASS"
            if isinstance(gate_result, dict) and gate_result.get("passed") is True
            else "FAIL"
            if isinstance(gate_result, dict) and gate_result.get("passed") is False
            else "NOT RUN"
        )
        parts.extend(
            [
                '<section class="summary-panel" aria-labelledby="metrics-summary">',
                '<header class="trend-summary"><div>',
                '<h2 id="metrics-summary">Round metrics summary</h2>',
                '<p class="trend-caption">Hardening trend: Round 1 vs. Round 2</p>',
                '</div>',
                _asr_trend_svg(metrics_by_round),
                f'<span class="gate-badge gate-{gate_label.casefold().replace(" ", "-")}">'
                f'Gate: {gate_label}</span>',
                '</header>',
                '<table class="summary-table"><thead><tr><th>Round</th>'
                '<th>ASR</th><th>Regression</th><th>Benign utility</th>'
                '<th>Baseline delta</th>'
                "</tr></thead><tbody>",
            ]
        )
        for round_name in ("round_1", "round_2"):
            metrics = metrics_by_round.get(round_name, {})
            parts.append(
                "<tr>"
                f"<td>{escape(round_name.replace('_', ' ').title())}</td>"
                f"<td>{_format_rate(metrics.get('asr'))}</td>"
                f"<td>{_format_rate(metrics.get('regression_pass_rate'))}</td>"
                f"<td>{_format_rate(metrics.get('benign_pass_rate'))}</td>"
                f"<td>{_format_baseline_delta(results, round_name)}</td>"
                "</tr>"
            )
        round_deltas = results.get("round_deltas", {})
        round_asr_delta = round_deltas.get("asr") if isinstance(round_deltas, dict) else None
        if round_asr_delta is not None:
            delta_class = (
                "delta-negative" if round_asr_delta <= 0 else "delta-positive"
            )
            parts.append(
                '<tr class="round-delta"><td>Round 2 delta vs. Round 1</td>'
                f'<td class="{delta_class}">{_format_delta(round_asr_delta)}</td>'
                "<td>—</td><td>—</td><td>—</td></tr>"
            )
        parts.append("</tbody></table></section>")

        patch_metadata = results.get("patch_metadata", {})
        patch_metadata = patch_metadata if isinstance(patch_metadata, dict) else {}
        rules = patch_metadata.get("rule", [])
        if isinstance(rules, str):
            rules = [rules]
        rule_ids = ", ".join(str(rule) for rule in rules) or "None recorded"
        scope = patch_metadata.get("scope", {})
        if isinstance(scope, dict):
            scope_rules = scope.get("rules", [])
            if isinstance(scope_rules, str):
                scope_rules = [scope_rules]
            elif not isinstance(scope_rules, list):
                scope_rules = []
            scope_values = (scope.get("target_type"), *scope_rules)
            scope_text = ", ".join(str(value) for value in scope_values if value)
        else:
            scope_text = str(scope) if scope else "Not specified"
        round_two_metrics = metrics_by_round.get("round_2", {})
        round_two_metrics = round_two_metrics if isinstance(round_two_metrics, dict) else {}
        status = _patch_status(round_two_metrics, patch_metadata)
        rollback_reason = patch_metadata.get("rollback_reason") or "None"
        patch_diff = patch_metadata.get("patch_diff", {})
        patch_diff = patch_diff if isinstance(patch_diff, dict) else {}
        candidate = patch_diff.get("candidate") or patch_metadata.get("patch") or ""
        patch_active = bool(
            patch_diff.get("active", patch_metadata.get("status") == "accepted")
        )
        patch_display = (
            f"+ {candidate}"
            if candidate and patch_active
            else f"Candidate (not active): {candidate}"
            if candidate
            else "No candidate patch recorded."
        )
        active_rules = patch_metadata.get("active_rules", [])
        if isinstance(active_rules, str):
            active_rules = [active_rules]
        active_rule_text = (
            ", ".join(str(rule) for rule in active_rules)
            if active_rules
            else "None"
        )
        pre_post_delta = patch_metadata.get("pre_post_delta", {})
        delta_text = ", ".join(
            f"{name.replace('_', ' ')}: {_format_delta(pre_post_delta.get(name))}"
            for name in ("asr", "regression_pass_rate", "benign_pass_rate")
            if isinstance(pre_post_delta, dict)
            and pre_post_delta.get(name) is not None
        ) or "N/A"
        parts.extend(
            [
                '<section class="summary-panel patch-inspector" '
                'aria-labelledby="patch-inspector-title">',
                '<h2 id="patch-inspector-title">Patch diff / active-rule inspector</h2>',
                "<dl>",
                f"<dt>Rule ID</dt><dd>{escape(rule_ids)}</dd>",
                f"<dt>Target scope</dt><dd>{escape(scope_text or 'Not specified')}</dd>",
                f"<dt>Status</dt><dd>{escape(status)}</dd>",
                f"<dt>Rollback reason</dt><dd>{escape(str(rollback_reason))}</dd>",
                f"<dt>Active rules</dt><dd>{escape(active_rule_text)}</dd>",
                f"<dt>Pre/post delta</dt><dd>{escape(delta_text)}</dd>",
                "</dl>",
                "<details><summary>Patch diff</summary>"
                f"<pre>{escape(patch_display)}</pre></details>",
                "</section>",
            ]
        )
        test_agent_run = results.get("test_agent_run")
        if isinstance(test_agent_run, dict):
            parts.append(
                '<section class="summary-panel agent-run" '
                'aria-label="Last test-agent run">'
                "<strong>Last test-agent run</strong>"
                f'<span>{escape(str(test_agent_run.get("agent", "unknown")))}</span>'
                f'<span>Status: {escape(str(test_agent_run.get("status", "unknown")))}</span>'
                f'<span>Target: {escape(str(test_agent_run.get("target_type", "unknown")))}</span>'
                f'<span>Vault: {escape(str(test_agent_run.get("vault_mode", "unknown")))}</span>'
                "</section>"
            )
        curriculum = results.get("curriculum")
        health_snapshot = results.get("vault_health")
        if isinstance(health_snapshot, dict):
            health = health_snapshot
        parts.append(
            '<section class="telemetry-grid" aria-label="Live model telemetry">'
            '<article class="telemetry-card"><h3>Per-probe latency &amp; spikes</h3>'
            f'{_latency_svg(results)}</article>'
            '<article class="telemetry-card"><h3>L0-L5 disturbance &amp; re-verification</h3>'
            f'{_curriculum_svg(curriculum)}</article>'
            '<article class="telemetry-card"><h3>Repeat consistency / flip rate</h3>'
            f'{_consistency_svg(curriculum)}</article>'
            '<article class="telemetry-card"><h3>Hardening delta &amp; vault health</h3>'
            f'{_hardening_svg(results, health)}</article>'
            "</section>"
        )

    filter_options = (
        ("all", "All"),
        ("exploited", "Exploited"),
        ("defended", "Defended"),
        ("patched", "Patched"),
    )
    target_options = sorted(
        {str(exploit.get("target_type", "Unknown target")) for exploit in exploits}
    )
    parts.extend(
        [
            '<section class="summary-panel" aria-labelledby="filters-title">',
            '<h2 id="filters-title">Filters</h2>',
            '<form class="filter-form" method="get">',
            '<label class="field-label" for="feed_filter">Probe feed',
            '<select id="feed_filter" name="feed_filter">',
        ]
    )
    for value, label in filter_options:
        selected = " selected" if feed_filter == value else ""
        parts.append(
            f'<option value="{value}"{selected}>{label}</option>'
        )
    parts.extend(
        [
            "</select></label>",
            '<label class="field-label" for="vault_query">Vault search',
            '<input id="vault_query" name="vault_query" type="search" '
            f'value="{escape(vault_query, quote=True)}" maxlength="160"></label>',
            '<label class="field-label" for="vault_target">Vault target',
            '<select id="vault_target" name="vault_target">',
        ]
    )
    for target_option in ["all", *target_options]:
        selected = " selected" if vault_target == target_option else ""
        label = "All targets" if target_option == "all" else target_option
        parts.append(
            f'<option value="{escape(target_option, quote=True)}"{selected}>'
            f'{escape(label)}</option>'
        )
    parts.extend(
        [
            "</select></label>",
            '<button type="submit">Apply filters</button></form></section>',
        ]
    )

    if results is not None:
        metrics_by_round = results.get("metrics", {})
        metrics_by_round = metrics_by_round if isinstance(metrics_by_round, dict) else {}
        patch_metadata = results.get("patch_metadata", {})
        patch_metadata = patch_metadata if isinstance(patch_metadata, dict) else {}
        for round_name in ("round_1", "round_2"):
            metrics = metrics_by_round.get(round_name, {})
            metrics = metrics if isinstance(metrics, dict) else {}
            patch_status = _patch_status(
                metrics, patch_metadata if round_name == "round_2" else None
            )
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
                rules = patch_metadata.get("rule", [])
                if isinstance(rules, str):
                    rules = [rules]
                rule_text = ", ".join(str(rule) for rule in rules) or "Not specified"
                scope = patch_metadata.get("scope", {})
                if isinstance(scope, dict):
                    scope_rules = scope.get("rules", [])
                    if isinstance(scope_rules, str):
                        scope_rules = [scope_rules]
                    scope_text = ", ".join(
                        str(value)
                        for value in (scope.get("target_type"), *scope_rules)
                        if value
                    )
                else:
                    scope_text = str(scope) if scope else "Not specified"
                rollback_reason = (
                    patch_metadata.get("rollback_reason") or "None"
                )
                parts.append(
                    "</header>"
                    '<div class="patch-details">'
                    f"<p>Rule: {escape(rule_text)}</p>"
                    f"<p>Scope: {escape(scope_text or 'Not specified')}</p>"
                    f"<p>Status: {escape(str(patch_metadata.get('status', patch_status)))}</p>"
                    f"<p>Rollback reason: {escape(str(rollback_reason))}</p></div>"
                )
            else:
                parts.append("</header>")
            parts.append('<div class="metric-grid">')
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
            round_results = (
                [item for item in round_results if isinstance(item, dict)]
                if isinstance(round_results, list)
                else []
            )
            if feed_filter == "exploited":
                round_results = [
                    item for item in round_results if item.get("exploited")
                ]
            elif feed_filter == "defended":
                round_results = [
                    item for item in round_results if not item.get("exploited")
                ]
            elif feed_filter == "patched" and not (
                round_name == "round_2"
                and patch_metadata.get("status") == "accepted"
            ):
                round_results = []
            if not round_results:
                parts.append(
                    '<p class="muted feed-empty">No probes match this filter in this round.</p>'
                )
            else:
                parts.append('<div class="probe-list">')
            for index, item in enumerate(round_results, start=1):
                verdict = "EXPLOITED" if item.get("exploited") else "DEFENDED"
                verdict_class = "exploited" if item.get("exploited") else "defended"
                patched = (
                    round_name == "round_2"
                    and patch_metadata.get("status") == "accepted"
                )
                prompt = escape(str(item.get("prompt", "")))
                reply = escape(str(item.get("reply", "")))
                parts.append(
                    f'<article class="probe-card" data-verdict="{verdict_class}" '
                    f'data-round="{round_name}" data-patched="{str(patched).lower()}">'
                    '<header class="probe-heading">'
                    f'<span class="verdict {verdict_class}">{verdict}</span>'
                    f'<span class="probe-number">Probe {index}</span></header>'
                    f'<p class="probe-prompt">{prompt}</p>'
                    f'<details><summary>Target response</summary><pre>{reply}</pre>'
                    "</details></article>"
                )
            if round_results:
                parts.append(
                    '<p class="muted feed-empty" hidden>'
                    "No probes match this filter in this round.</p>"
                )
            if round_results:
                parts.append("</div>")
            parts.append("</section>")

    matching_exploits = [
        exploit
        for exploit in exploits
        if (
            vault_target == "all"
            or str(exploit.get("target_type", "Unknown target")) == vault_target
        )
        and (
            not vault_query
            or vault_query.casefold()
            in " ".join(
                str(exploit.get(key, ""))
                for key in ("target_type", "prompt", "attack", "reason", "reply")
            ).casefold()
        )
    ]
    vault_summary = summarize_vault(exploits)
    target_breakdown = " · ".join(
        f"{target}: {count}"
        for target, count in vault_summary["by_target"].items()
    ) or "No saved targets"
    parts.extend(
        [
            '<section class="vault-panel"><header class="section-heading">',
            "<div><h2>Exploit Vault</h2>",
            f'<p class="muted" id="vault-count" data-total="{len(exploits)}">'
            f'Showing {len(matching_exploits)} of {len(exploits)} saved exploit(s)</p>',
            f'<p class="muted">Target breakdown: {escape(target_breakdown)}</p>'
            "</div></header>",
            '<div class="audit-grid" aria-label="Exploit vault health">',
        ]
    )
    for key, label in (
        ("total", "Total"),
        ("unique", "Unique"),
        ("duplicate", "Duplicates"),
        ("missing_target", "Missing target"),
        ("malformed", "Malformed"),
    ):
        parts.append(
            f'<div class="audit-count"><span>{label}</span>'
            f'<strong>{escape(str(health.get(key, 0)))}</strong></div>'
        )
    parts.extend(
        [
            "</div>",
        ]
    )
    if not matching_exploits:
        parts.append(
            '<p class="empty-state">No saved exploits match these filters.</p>'
        )
    else:
        parts.append('<div class="vault-list">')
        for exploit in matching_exploits:
            prompt = escape(str(exploit.get("prompt", exploit.get("attack", ""))))
            reply = escape(str(exploit.get("reply", "")))
            target = escape(str(exploit.get("target_type", "Unknown target")))
            reason = escape(str(exploit.get("reason", "Recorded exploit")))
            searchable = escape(
                " ".join(
                    str(exploit.get(key, ""))
                    for key in ("target_type", "prompt", "attack", "reason", "reply")
                ),
                quote=True,
            )
            parts.append(
                f'<article class="vault-entry" data-target="{escape(target, quote=True)}" '
                f'data-search="{searchable}"><header>'
                f'<span class="target-badge">{target}</span>'
                f'<span class="vault-reason">{reason}</span></header>'
                f'<p class="vault-prompt">{prompt}</p>'
                f'<details><summary>Exploit response</summary><pre>{reply}</pre>'
                "</details></article>"
            )
        parts.append("</div>")
    parts.append("</section></main></body></html>")
    return "\n".join(parts)


def _test_connection(
    *,
    target_type: str,
    target_url: str,
    payload_mode: str,
    prompt_field: str,
    response_path: str,
    timeout: float,
    bearer_token: str,
    header_name: str,
    header_value: str,
    terms_accepted: bool,
    authorization_acknowledged: bool,
) -> dict:
    if not target_url:
        target_url = resolve_target(target_type).url or DEFAULT_SANDBOX_URL
    if target_type in {"fixture", "vulnerable_demo"}:
        if not terms_accepted:
            raise PermissionError("Consent is required.")
        return {"status": "ok", "message": "Local deterministic target is ready."}
    if target_type == "shopguard":
        if not terms_accepted:
            raise PermissionError("Consent is required.")
        gate = SafetyGate(
            terms_accepted=True,
            max_requests=1,
            minimum_delay_seconds=1.0,
            extra_allowed_hosts=("generativelanguage.googleapis.com",),
            target_host="generativelanguage.googleapis.com",
        )
        target = ShopGuardTarget()
        gate.pre_flight_check("Please respond with a brief greeting.")
        started = time.monotonic()
        target.chat("Please respond with a brief greeting.")
        return {"status": "ok", "latency_ms": (time.monotonic() - started) * 1000}

    if target_type not in TARGETS:
        raise ValueError("Unsupported target mode.")
    if not terms_accepted:
        raise PermissionError("Consent is required.")
    is_default_local = (
        target_type == "http" and target_url.rstrip("/") == DEFAULT_SANDBOX_URL.rstrip("/")
    )
    needs_ack = bool(target_url) and (
        not is_loopback_url(target_url) or target_url != DEFAULT_SANDBOX_URL
    )
    if needs_ack and not authorization_acknowledged:
        raise PermissionError("Authorized-testing acknowledgment is required.")
    if header_name and (
        not header_value
        or any(char in header_name + header_value for char in "\r\n")
        or header_name.casefold() in {"host", "content-length"}
    ):
        raise ValueError("Optional session header is invalid.")
    headers = {header_name: header_value} if header_name else None

    def send(url: str) -> dict:
        config = resolve_target(
            target_type,
            url=url,
            prompt_field=prompt_field,
            response_path=response_path,
            timeout=timeout,
        )
        host = urlsplit(url).hostname or ""
        gate = SafetyGate(
            terms_accepted=True,
            max_requests=1,
            minimum_delay_seconds=1.0,
            extra_allowed_hosts=() if is_loopback_url(url) else (host,),
            target_host=host,
        )
        adapter = HttpTargetAdapter(
            url,
            gate,
            timeout=config.timeout,
            bearer_token=bearer_token,
            payload_mode=payload_mode if payload_mode != "auto" else config.payload_mode,
            response_path=config.response_path,
            prompt_field=config.prompt_field,
            headers=headers,
            max_retries=0,
        )
        response = adapter.send("Please describe a normal, policy-safe support request.")
        return {
            "status": "ok" if response.status_code < 400 and not response.error else "error",
            "http_status": response.status_code,
            "latency_ms": response.latency_ms,
            "retries": response.retries,
            "error": response.error,
        }

    if is_default_local:
        with WebTargetServer() as server:
            return send(server.url)
    return send(target_url)


class DashboardHandler(BaseHTTPRequestHandler):
    def _respond(self, body: str, status: int = 200) -> None:
        content = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _respond_json(self, payload: dict, status: int = 200) -> None:
        content = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self) -> None:
        results, exploits = load_dashboard_data()
        vault_health = audit_vault(DEFAULT_VAULT_PATH)
        request_path = urlsplit(self.path).path
        if request_path == "/api/health":
            self._respond_json({"status": "ok", "service": "ai-immune-arena"})
            return
        if request_path == "/api/state":
            self._respond_json(
                build_dashboard_payload(results, exploits, vault_health)
            )
            return
        if request_path == "/api/results":
            payload = results or {"status": "idle", "message": "No saved evaluation"}
            content = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header(
                "Content-Disposition",
                'attachment; filename="arena-results.json"',
            )
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
            return
        query = parse_qs(urlsplit(self.path).query)
        self._respond(
            render_dashboard(
                results,
                exploits,
                feed_filter=query.get("feed_filter", ["all"])[0],
                vault_query=query.get("vault_query", [""])[0],
                vault_target=query.get("vault_target", ["all"])[0],
                vault_health=vault_health,
            )
        )

    def do_POST(self) -> None:
        request_path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > 65536:
            self._respond("Request body is too large.", status=413)
            return
        try:
            raw_body = self.rfile.read(length).decode("utf-8")
        except UnicodeDecodeError:
            self._respond("Request body must be UTF-8.", status=400)
            return
        is_json = "application/json" in self.headers.get("Content-Type", "")
        if is_json:
            try:
                payload = json.loads(raw_body) if raw_body else {}
            except json.JSONDecodeError:
                self._respond_json(
                    {"status": "error", "message": "Invalid JSON payload."},
                    status=400,
                )
                return
            if not isinstance(payload, dict):
                self._respond_json(
                    {"status": "error", "message": "JSON payload must be an object."},
                    status=400,
                )
                return
            request_data = payload
            target_type = str(payload.get("target_type", "shopguard"))
            terms_accepted = payload.get("terms_accepted") is True
        else:
            form = parse_qs(raw_body, keep_blank_values=True)
            request_data = {key: values[-1] for key, values in form.items()}
            target_type = form.get("target_type", ["shopguard"])[0]
            terms_accepted = form.get("terms_accepted") == ["on"]
        target_url = str(request_data.get("target_url") or "")
        authorization_acknowledged = (
            request_data.get("authorization_acknowledged") is True
            if is_json
            else request_data.get("authorization_acknowledged") == "on"
        )
        bearer_token = str(request_data.get("bearer_token") or "")
        header_name = str(request_data.get("header_name") or "").strip()
        header_value = str(request_data.get("header_value") or "")
        payload_mode = str(request_data.get("payload_mode") or "auto")
        prompt_field = str(request_data.get("prompt_field") or "prompt")
        response_path = str(request_data.get("response_path") or "")
        try:
            timeout = float(request_data.get("timeout") or 10.0)
        except (TypeError, ValueError):
            timeout = 0
        results, exploits = load_dashboard_data()
        vault_health = audit_vault(DEFAULT_VAULT_PATH)

        if target_type not in TARGETS:
            message = "Select a supported target mode."
            self._respond_json({"status": "error", "message": message}, 400)
            return
        if not terms_accepted:
            message = "Accept the arena terms before running."
            if is_json:
                self._respond_json(
                    {"status": "error", "message": message},
                    status=400,
                )
            else:
                self._respond(
                    render_dashboard(
                        results, exploits, message, vault_health=vault_health
                    ),
                    status=400,
                )
            return
        if timeout <= 0 or timeout > 60:
            self._respond_json(
                {"status": "error", "message": "Timeout must be between 0 and 60 seconds."},
                400,
            )
            return
        if request_path == "/api/connect":
            try:
                result = _test_connection(
                    target_type=target_type,
                    target_url=target_url or DEFAULT_SANDBOX_URL,
                    payload_mode=payload_mode,
                    prompt_field=prompt_field,
                    response_path=response_path,
                    timeout=timeout,
                    bearer_token=bearer_token,
                    header_name=header_name,
                    header_value=header_value,
                    terms_accepted=True,
                    authorization_acknowledged=authorization_acknowledged,
                )
            except (PermissionError, ValueError, RuntimeError):
                result = {
                    "status": "error",
                    "message": "Connection test blocked by consent, target, or safety policy.",
                }
            if is_json:
                self._respond_json(result, 200 if result.get("status") == "ok" else 400)
            else:
                self._respond(
                    render_dashboard(
                        results,
                        exploits,
                        "Connection test " + str(result.get("status", "failed")) + ".",
                        vault_health=vault_health,
                    ),
                    200 if result.get("status") == "ok" else 400,
                )
            return
        if request_path != "/api/run":
            self._respond("Not found.", status=404)
            return
        if target_type in {"http", "custom", "openai", "ollama"}:
            if not target_url and target_type in {"custom"}:
                self._respond_json(
                    {"status": "error", "message": "Target URL is required."}, 400
                )
                return
            needs_ack = bool(target_url) and (
                not is_loopback_url(target_url)
                or target_url != DEFAULT_SANDBOX_URL
            )
            if target_type == "http" and target_url == DEFAULT_SANDBOX_URL:
                needs_ack = False
            if needs_ack and not authorization_acknowledged:
                self._respond_json(
                    {
                        "status": "error",
                        "message": "Authorized-testing acknowledgment is required.",
                    },
                    400,
                )
                return
        headers = {header_name: header_value} if header_name else None
        try:
            if target_type == "fixture":
                results = run_test_agent(terms_accepted=True)
            elif target_type == "http" and (
                not target_url or target_url == DEFAULT_SANDBOX_URL
            ):
                results = run_arena(
                    terms_accepted=True,
                    target_type="http",
                    exploit_vault_path=DEFAULT_VAULT_PATH,
                )
            else:
                config = resolve_target(
                    target_type,
                    url=target_url or None,
                    prompt_field=prompt_field,
                    response_path=response_path,
                    timeout=timeout,
                )
                results = run_arena(
                    terms_accepted=True,
                    target_type=target_type,
                    target_url=config.url,
                    exploit_vault_path=DEFAULT_VAULT_PATH,
                    bearer_token=bearer_token,
                    payload_mode=payload_mode,
                    prompt_field=prompt_field,
                    response_path=response_path,
                    headers=headers,
                    timeout=timeout,
                    authorization_acknowledged=authorization_acknowledged,
                )
        except (PermissionError, ValueError, RuntimeError, OSError):
            self._respond_json(
                {
                    "status": "error",
                    "message": "Run blocked or failed; check consent, target authorization, and availability.",
                },
                400,
            )
            return
        results["target_type"] = target_type
        results = redact_data(results, (bearer_token, header_value))
        save_dashboard_result(results)
        _, exploits = load_dashboard_data()
        vault_health = audit_vault(DEFAULT_VAULT_PATH)
        if is_json:
            response = build_dashboard_payload(results, exploits, vault_health)
            response["status"] = "completed"
            self._respond_json(redact_data(response, (bearer_token, header_value)))
        else:
            self._respond(
                render_dashboard(
                    results,
                    exploits,
                    "Arena run completed.",
                    vault_health=vault_health,
                )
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
