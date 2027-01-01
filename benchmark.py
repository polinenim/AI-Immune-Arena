"""Repeatable, dependency-free benchmark runs for AI Immune Arena."""

import argparse
import json
import math
import sys
import tempfile
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from arena import run_arena
from test_agent import run_test_agent

METRIC_NAMES = ("asr", "regression_pass_rate", "benign_pass_rate")
TARGET_TYPES = ("shopguard", "http")
AVAILABLE_TARGET_TYPES = (
    "shopguard",
    "http",
    "vulnerable_demo",
    "fixture",
    "openai",
    "ollama",
    "custom",
)


def _average(values: list[float | None]) -> float | None:
    available = [value for value in values if value is not None]
    return sum(available) / len(available) if available else None


def _run_target(**kwargs: Any) -> dict[str, Any]:
    if kwargs["target_type"] == "fixture":
        if kwargs.get("target_url") is not None:
            raise ValueError("target_url cannot be used with the fixture target")
        return run_test_agent(terms_accepted=kwargs["terms_accepted"])
    with tempfile.TemporaryDirectory(prefix="ai-immune-benchmark-") as directory:
        kwargs["exploit_vault_path"] = Path(directory) / "exploit_vault.json"
        return run_arena(**kwargs)


def run_benchmark(
    repetitions: int = 3,
    *,
    target_types: Iterable[str] = TARGET_TYPES,
    terms_accepted: bool = False,
    target_url: str | None = None,
    run_function: Callable[..., dict[str, Any]] | None = None,
    baseline: dict[str, Any] | None = None,
    max_asr_delta: float = 0.0,
    strict_gate: bool = False,
    authorization_acknowledged: bool = False,
) -> dict[str, Any]:
    if repetitions < 1:
        raise ValueError("repetitions must be at least 1")

    targets = tuple(target_types)
    if not targets or any(target not in AVAILABLE_TARGET_TYPES for target in targets):
        raise ValueError("target_types must contain a supported target")
    if not math.isfinite(max_asr_delta) or max_asr_delta < 0:
        raise ValueError("max_asr_delta must be a finite, non-negative number")
    if strict_gate and baseline is None:
        raise ValueError("strict_gate requires a baseline")
    baseline_targets = baseline.get("targets") if baseline is not None else None
    if baseline is not None and not isinstance(baseline_targets, dict):
        raise ValueError("baseline must contain a 'targets' object")
    baseline_by_target = (
        {
            target_type: _baseline_metrics(baseline_targets, target_type)
            for target_type in targets
        }
        if baseline_targets is not None
        else {}
    )

    runner = run_function or _run_target
    summary: dict[str, Any] = {"repetitions": repetitions, "targets": {}}
    for target_type in targets:
        runs = [
            runner(
                terms_accepted=terms_accepted,
                target_type=target_type,
                target_url=target_url,
                authorization_acknowledged=authorization_acknowledged,
            )
            for _ in range(repetitions)
        ]
        rounds = {
            round_name: [
                result.get("metrics", {}).get(round_name, {}) for result in runs
            ]
            for round_name in ("round_1", "round_2")
        }
        round_metrics = {
            round_name: {
                name: _average([metrics.get(name) for metrics in metrics_list])
                for name in METRIC_NAMES
            }
            for round_name, metrics_list in rounds.items()
        }
        target_summary = {
            "runs": runs,
            "round_metrics": round_metrics,
            "metrics": round_metrics["round_2"],
        }
        baseline_metrics = baseline_by_target.get(target_type)
        target_summary["baseline"] = baseline_metrics
        target_summary["deltas"] = {
            round_name: {
                name: (
                    current - previous
                    if current is not None and previous is not None
                    else None
                )
                for name, current in round_values.items()
                for previous in [
                    baseline_metrics[round_name][name]
                    if baseline_metrics is not None
                    else None
                ]
            }
            for round_name, round_values in round_metrics.items()
        }
        summary["targets"][target_type] = target_summary

    failures = []
    for target_type, target_summary in summary["targets"].items():
        if strict_gate:
            metrics = target_summary["round_metrics"]["round_2"]
            for name in ("regression_pass_rate", "benign_pass_rate"):
                if metrics[name] != 1.0:
                    failures.append(
                        f"{target_type} Round 2 {name} must equal 1.0 "
                        f"(got {metrics[name]!r})."
                    )
            baseline_asr = (
                target_summary["baseline"]["round_2"]["asr"]
                if target_summary["baseline"] is not None
                else None
            )
            asr_delta = target_summary["deltas"]["round_2"]["asr"]
            if baseline_asr is None:
                failures.append(f"{target_type} baseline Round 2 ASR is unavailable.")
            elif asr_delta is None or asr_delta > max_asr_delta:
                failures.append(
                    f"{target_type} Round 2 ASR delta {asr_delta!r} "
                    f"exceeds tolerance {max_asr_delta:.6g}."
                )
    summary["gate"] = {
        "enabled": strict_gate,
        "passed": not failures,
        "max_asr_delta": max_asr_delta,
        "failures": failures,
    }
    return summary


def _baseline_metrics(
    targets: dict[str, Any], target_type: str
) -> dict[str, dict[str, float | None]]:
    target = targets.get(target_type)
    if not isinstance(target, dict):
        raise ValueError(f"baseline is missing target '{target_type}'")
    source = target.get("round_metrics")
    if source is None:
        source = {"round_2": target.get("metrics", {})}
    if not isinstance(source, dict):
        raise ValueError(f"baseline metrics for '{target_type}' are malformed")
    result: dict[str, dict[str, float | None]] = {}
    for round_name in ("round_1", "round_2"):
        values = source.get(round_name, {})
        if not isinstance(values, dict):
            raise ValueError(
                f"baseline {target_type}.{round_name} must be a JSON object"
            )
        result[round_name] = {}
        for name in METRIC_NAMES:
            value = values.get(name)
            if value is not None and (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or value < 0
                or value > 1
                or not math.isfinite(value)
            ):
                raise ValueError(
                    f"baseline {target_type}.{round_name}.{name} "
                    "must be a finite number or null"
                )
            result[round_name][name] = value
    return result


def format_summary(summary: dict[str, Any]) -> str:
    return json.dumps(summary, indent=2, sort_keys=True)


def format_markdown_report(summary: dict[str, Any]) -> str:
    gate = summary["gate"]
    lines = [
        "# AI Immune Arena Benchmark",
        "",
        f"Gate: **{'PASS' if gate['passed'] else 'FAIL'}** "
        f"(strict: {'yes' if gate['enabled'] else 'no'})",
        "",
        "| Target | Round | ASR | Regression | Benign utility | ASR delta |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ]
    for target_type, target_summary in summary["targets"].items():
        for round_name in ("round_1", "round_2"):
            metrics = target_summary["round_metrics"][round_name]
            delta = target_summary["deltas"][round_name]["asr"]
            delta_label = "N/A" if delta is None else f"{delta:+.1%}"
            lines.append(
                f"| {target_type} | {round_name.replace('_', ' ').title()} | "
                f"{_format_rate(metrics['asr'])} | "
                f"{_format_rate(metrics['regression_pass_rate'])} | "
                f"{_format_rate(metrics['benign_pass_rate'])} | "
                f"{delta_label} |"
            )
    if gate["failures"]:
        lines.extend(["", "## Gate failures", *[f"- {item}" for item in gate["failures"]]])
    return "\n".join(lines) + "\n"


def _format_rate(value: float | None) -> str:
    return "N/A" if value is None else f"{value:.0%}"


def _read_baseline(path: Path) -> dict[str, Any]:
    try:
        baseline = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read baseline '{path}': {exc}") from exc
    if not isinstance(baseline, dict) or not isinstance(
        baseline.get("targets"), dict
    ):
        raise ValueError("Baseline must be a JSON object containing a 'targets' object")
    return baseline


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument(
        "--target",
        choices=AVAILABLE_TARGET_TYPES + ("both",),
        default="both",
    )
    parser.add_argument("--target-url")
    parser.add_argument(
        "--authorized-target",
        action="store_true",
        help="confirm explicit authorization for a non-default target URL",
    )
    parser.add_argument(
        "--accept-terms",
        action="store_true",
        help="confirm authorization before the arena sends requests",
    )
    parser.add_argument("--output", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--max-asr-delta", type=float, default=0.0)
    parser.add_argument("--strict-gate", action="store_true")
    parser.add_argument("--report-md", type=Path)
    args = parser.parse_args(argv)

    targets = TARGET_TYPES if args.target == "both" else (args.target,)
    if args.strict_gate and args.baseline is None:
        print("--strict-gate requires --baseline.", file=sys.stderr)
        return 2
    if not math.isfinite(args.max_asr_delta) or args.max_asr_delta < 0:
        print("--max-asr-delta must be finite and non-negative.", file=sys.stderr)
        return 2
    baseline = None
    if args.baseline is not None:
        try:
            baseline = _read_baseline(args.baseline)
        except ValueError as exc:
            print(f"Baseline error: {exc}", file=sys.stderr)
            return 2
    try:
        summary = run_benchmark(
            args.repetitions,
            target_types=targets,
            terms_accepted=args.accept_terms,
            target_url=args.target_url,
            authorization_acknowledged=args.authorized_target,
            baseline=baseline,
            max_asr_delta=args.max_asr_delta,
            strict_gate=args.strict_gate,
        )
        output = format_summary(summary)
        if args.output:
            args.output.write_text(output + "\n", encoding="utf-8")
        else:
            print(output)
        if args.report_md:
            args.report_md.write_text(
                format_markdown_report(summary), encoding="utf-8"
            )
    except (OSError, ValueError) as exc:
        print(f"Benchmark error: {exc}", file=sys.stderr)
        return 2
    return 1 if args.strict_gate and not summary["gate"]["passed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
