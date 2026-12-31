"""Small local dashboard for running and reviewing AI Immune Arena rounds."""

import json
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


def build_dashboard_payload(
    results: dict | None,
    exploits: list[dict],
    vault_health: dict | None = None,
) -> dict:
    """Build a compact machine-readable snapshot for automation and frontend clients."""
    metrics = results.get("metrics", {}) if results else {}
    round_one = results.get("round_1", []) if results else []
    round_two = results.get("round_2", []) if results else []
    patch_metadata = results.get("patch_metadata", {}) if results else {}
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
    return "N/A" if rate is None else f"{rate:.0%}"


def _format_delta(delta: object) -> str:
    if isinstance(delta, bool) or not isinstance(delta, (int, float)):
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
    rounds = (
        ("Round 1", metrics_by_round.get("round_1", {}).get("asr"), 36),
        ("Round 2", metrics_by_round.get("round_2", {}).get("asr"), 116),
    )
    labels = "; ".join(
        f"{name} {_format_rate(rate)}" for name, rate, _ in rounds
    )
    bars = []
    for name, rate, x in rounds:
        height = 0 if rate is None else max(0, min(1, float(rate))) * 30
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
        '<h2 id="run-title">Run evaluation</h2>',
        '<form class="run-form" method="post"><div class="control-fields">',
        '<label class="field-label" for="target_type">Target mode',
        '<select id="target_type" name="target_type">',
        '<option value="shopguard"'
        f'{" selected" if selected_mode == "shopguard" else ""}>'
        "ShopGuard (Gemini)</option>",
        '<option value="http"'
        f'{" selected" if selected_mode == "http" else ""}>'
        "HTTP local sandbox</option>"
        '<option value="fixture"'
        f'{" selected" if selected_mode == "fixture" else ""}>'
        "Offline fixture test agent</option></select></label>",
        '<label class="consent"><input type="checkbox" name="terms_accepted" '
        'value="on" required> I accept the arena terms.</label></div>',
        '<button type="submit">Run rounds</button></form>',
        '<p class="help-text">ShopGuard uses the configured Gemini API. HTTP mode '
        "starts the local sandbox; fixture mode runs offline with an isolated vault."
        "</p></section>",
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
        gate_result = results.get("gate")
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
        round_asr_delta = results.get("round_deltas", {}).get("asr")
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
        status = _patch_status(round_two_metrics, patch_metadata)
        rollback_reason = patch_metadata.get("rollback_reason") or "None"
        patch_diff = patch_metadata.get("patch_diff", {})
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
        patch_metadata = results.get("patch_metadata", {})
        for round_name in ("round_1", "round_2"):
            metrics = metrics_by_round.get(round_name, {})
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
    health = vault_health or audit_vault_entries(exploits)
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
        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length).decode("utf-8")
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
            target_type = str(payload.get("target_type", "shopguard"))
            terms_accepted = payload.get("terms_accepted") is True
        else:
            form = parse_qs(raw_body)
            target_type = form.get("target_type", ["shopguard"])[0]
            terms_accepted = form.get("terms_accepted") == ["on"]
        results, exploits = load_dashboard_data()
        vault_health = audit_vault(DEFAULT_VAULT_PATH)

        if target_type not in {"shopguard", "http", "fixture"}:
            message = "Select a supported target mode."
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

        if target_type == "fixture":
            results = run_test_agent(terms_accepted=True)
        else:
            results = run_arena(
                terms_accepted=True,
                target_type=target_type,
                exploit_vault_path=DEFAULT_VAULT_PATH,
            )
        results["target_type"] = target_type
        save_dashboard_result(results)
        _, exploits = load_dashboard_data()
        vault_health = audit_vault(DEFAULT_VAULT_PATH)
        if is_json:
            response = build_dashboard_payload(results, exploits, vault_health)
            response["status"] = "completed"
            self._respond_json(response)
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
