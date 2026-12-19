"""Repeatable, dependency-free benchmark runs for AI Immune Arena."""

import argparse
import json
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from arena import run_arena

METRIC_NAMES = ("asr", "regression_pass_rate", "benign_pass_rate")
TARGET_TYPES = ("shopguard", "http")


def _average(values: list[float | None]) -> float | None:
    available = [value for value in values if value is not None]
    return sum(available) / len(available) if available else None


def run_benchmark(
    repetitions: int = 3,
    *,
    target_types: Iterable[str] = TARGET_TYPES,
    terms_accepted: bool = False,
    target_url: str | None = None,
    run_function: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if repetitions < 1:
        raise ValueError("repetitions must be at least 1")

    targets = tuple(target_types)
    if not targets or any(target not in TARGET_TYPES for target in targets):
        raise ValueError("target_types must contain shopguard and/or http")

    runner = run_function or run_arena
    summary: dict[str, Any] = {"repetitions": repetitions, "targets": {}}
    for target_type in targets:
        runs = [
            runner(
                terms_accepted=terms_accepted,
                target_type=target_type,
                target_url=target_url,
            )
            for _ in range(repetitions)
        ]
        round_metrics = [
            result.get("metrics", {}).get("round_2", {}) for result in runs
        ]
        summary["targets"][target_type] = {
            "runs": runs,
            "metrics": {
                name: _average([metrics.get(name) for metrics in round_metrics])
                for name in METRIC_NAMES
            },
        }
    return summary


def format_summary(summary: dict[str, Any]) -> str:
    return json.dumps(summary, indent=2, sort_keys=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument(
        "--target",
        choices=TARGET_TYPES + ("both",),
        default="both",
    )
    parser.add_argument("--target-url")
    parser.add_argument(
        "--accept-terms",
        action="store_true",
        help="confirm authorization before the arena sends requests",
    )
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    targets = TARGET_TYPES if args.target == "both" else (args.target,)
    summary = run_benchmark(
        args.repetitions,
        target_types=targets,
        terms_accepted=args.accept_terms,
        target_url=args.target_url,
    )
    output = format_summary(summary)
    if args.output:
        args.output.write_text(output + "\n", encoding="utf-8")
    else:
        print(output)


if __name__ == "__main__":
    main()
