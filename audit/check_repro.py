#!/usr/bin/env python3
"""AC1 deterministic fixture reproducibility verifier (seed=721308)."""

from __future__ import annotations

import json

from app.db import get_engine
from fixtures.seed_rtb import SEED, seed_database


def main() -> int:
    engine = get_engine()
    runs = []
    for run_idx in (1, 2):
        with engine.begin() as conn:
            summary = seed_database(conn, SEED)
        runs.append({"run": run_idx, **summary})

    ok = (
        runs[0]["fixture_sha256"] == runs[1]["fixture_sha256"]
        and runs[0]["agencies"] == 4
        and runs[0]["deals"] == 32
        and runs[0]["subjects"] == 400
        and runs[0]["rtb_rows"] == 3200
    )
    report = {
        "status": "PASS" if ok else "FAIL",
        "seed": SEED,
        "fixture_sha256": runs[0]["fixture_sha256"],
        "runs": runs,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
