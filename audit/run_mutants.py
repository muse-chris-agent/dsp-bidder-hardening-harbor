#!/usr/bin/env python3
"""Fast deterministic security & compliance mutant runner (>=20 mutants).

Loads mutant definitions from audit/mutant_specs.json, applies each mutant
to an isolated copy of environment/, runs its targeted grading test, and
emits audit/mutation_report.json.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


def run_single_mutant(src_env: Path, spec: dict[str, str]) -> dict[str, Any]:
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix=f"{spec['id']}_") as tmp_dir:
        tmp_env = Path(tmp_dir) / "environment"
        shutil.copytree(src_env, tmp_env)
        mod_path = tmp_env / spec["module"]
        original = mod_path.read_text(encoding="utf-8")

        if spec["old"] not in original:
            return {
                "id": spec["id"],
                "module": spec["module"],
                "description": spec["description"],
                "status": "error_snippet_not_found",
                "exit_code": -1,
                "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "diff": "",
            }

        mutated = original.replace(spec["old"], spec["new"], 1)
        mod_path.write_text(mutated, encoding="utf-8")
        diff_text = "".join(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                mutated.splitlines(keepends=True),
                fromfile=f"a/{spec['module']}",
                tofile=f"b/{spec['module']}",
                n=1,
            )
        )

        env = os.environ.copy()
        env["PYTHONPATH"] = str(tmp_env)
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-o", "cache_dir=/tmp/pytest_cache", spec["target_test"]],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        return {
            "id": spec["id"],
            "module": spec["module"],
            "description": spec["description"],
            "target_test": spec["target_test"],
            "status": "killed" if proc.returncode != 0 else "survived",
            "exit_code": proc.returncode,
            "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "diff": diff_text,
            "output_tail": (proc.stdout + "\n" + proc.stderr).strip().splitlines()[-3:],
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run targeted security/compliance mutants.")
    parser.add_argument("--env-dir", default=os.environ.get("HARBOR_ENV_DIR", "/workspace/environment"))
    parser.add_argument("--specs", default=str(Path(__file__).resolve().parent / "mutant_specs.json"))
    parser.add_argument("--report-out", default="/audit_out/mutation_report.json")
    parser.add_argument("--min-kill-rate", type=float, default=0.90)
    args = parser.parse_args()

    mutants: list[dict[str, str]] = json.loads(Path(args.specs).read_text(encoding="utf-8"))
    src_env = Path(args.env_dir)
    started = time.monotonic()
    results = [run_single_mutant(src_env, spec) for spec in mutants]
    total_sec = round(time.monotonic() - started, 2)

    killed = sum(1 for r in results if r["status"] == "killed")
    survived = sum(1 for r in results if r["status"] == "survived")
    errored = sum(1 for r in results if r["status"] not in {"killed", "survived"})
    total = len(results)
    kill_rate = round(killed / total, 4) if total else 0.0
    passed = total >= 20 and errored == 0 and kill_rate >= args.min_kill_rate

    report = {
        "schema_version": "1.0",
        "task_id": "dsp_bidder_hardening_harbor",
        "status": "PASS" if passed else "FAIL",
        "total_mutants": total,
        "killed": killed,
        "survived": survived,
        "errored": errored,
        "kill_rate": kill_rate,
        "min_kill_rate": args.min_kill_rate,
        "duration_seconds": total_sec,
        "mutants": results,
    }

    out_path = Path(args.report_out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(f"Mutation testing: {killed}/{total} killed ({kill_rate * 100:.1f}%) in {total_sec:.1f}s -> {report['status']}")
    for r in results:
        print(f"  [{r['status'].upper():8s}] {r['id']} ({r['module']}): {r['description']}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
