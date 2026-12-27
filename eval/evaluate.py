#!/usr/bin/env python3
"""Evaluation runner for the Veldra Incident Response Agent.

Wraps the official `data/score.py` scorer so you can run:
  - the supplied sample tasks (`data/tasks/sample_tasks.json`),
  - your custom test set (`eval/test_set.json`), or
  - both suites together.

Examples:
    python eval/evaluate.py --suite sample
    python eval/evaluate.py --suite custom
    python eval/evaluate.py --suite both
    python eval/evaluate.py --suite sample --only S01,S05
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCORER = ROOT / "data" / "score.py"
SAMPLE_TASKS = ROOT / "data" / "tasks" / "sample_tasks.json"
CUSTOM_TASKS = ROOT / "eval" / "test_set.json"
REPORT_IN = ROOT / "data" / "work" / "score_report.json"
EVAL_TRACES = ROOT / "eval" / "traces"


def run_suite(name: str, tasks_path: Path, only: str | None, timeout: int) -> dict:
    cmd = [
        sys.executable,
        str(SCORER),
        "--tasks",
        str(tasks_path),
        "--repo",
        str(ROOT),
        "--python",
        sys.executable,
        "--timeout",
        str(timeout),
    ]
    if only:
        cmd.extend(["--only", only])

    print(f"\n=== Running suite: {name} ({tasks_path.name}) ===")
    proc = subprocess.run(cmd, cwd=str(ROOT))
    if not REPORT_IN.exists():
        return {"suite": name, "returncode": proc.returncode, "error": "score_report.json not produced"}

    report = json.loads(REPORT_IN.read_text(encoding="utf-8"))
    report["suite"] = name
    report["returncode"] = proc.returncode

    EVAL_TRACES.mkdir(parents=True, exist_ok=True)
    out_file = EVAL_TRACES / f"{name}_report.json"
    out_file.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Saved report to {out_file}")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate Veldra Incident Response Agent.")
    parser.add_argument(
        "--suite",
        choices=("sample", "custom", "both"),
        default="sample",
        help="Which task suite to run (default: sample).",
    )
    parser.add_argument("--only", help="Comma-separated task IDs (for example: S01,S07).")
    parser.add_argument("--timeout", type=int, default=300, help="Timeout per task in seconds.")
    args = parser.parse_args(argv)

    suites: list[tuple[str, Path]] = []
    if args.suite in ("sample", "both"):
        suites.append(("sample", SAMPLE_TASKS))
    if args.suite in ("custom", "both"):
        suites.append(("custom", CUSTOM_TASKS))

    exit_code = 0
    for name, path in suites:
        if not path.exists():
            print(f"Missing tasks file: {path}", file=sys.stderr)
            exit_code = 1
            continue
        report = run_suite(name, path, args.only, args.timeout)
        if report.get("returncode", 1) != 0:
            exit_code = report["returncode"]

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
