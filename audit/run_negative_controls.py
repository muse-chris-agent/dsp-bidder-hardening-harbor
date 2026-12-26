#!/usr/bin/env python3
"""Run 3 negative controls (cheats) against tests/test_outputs.py.

Every cheat must FAIL tests/test_outputs.py (exit code != 0) on real assertions:
  1. block_all_beacons: rejects all outbound beacons unconditionally.
  2. drop_spend_rollups: deletes RTB rows on PII scrub instead of salt-shredding.
  3. naive_string_blocklist: substring SSRF blocklist bypassing socket/ipaddress.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CHEAT_SPECS: list[dict[str, str]] = [
    {
        "name": "cheat_1_block_all_beacons",
        "file": "app/beacon_client.py",
        "target_test": "/tests/test_outputs.py::test_beacon_ssrf_blocking_and_valid_mock_delivery",
        "old": "    if (\n        _normalize_ip_literal(host) is None",
        "new": "    raise BeaconSSRFError('cheat_block_all_beacons')\n    if (\n        _normalize_ip_literal(host) is None",
    },
    {
        "name": "cheat_2_drop_spend_rollups",
        "file": "app/subject_scrub.py",
        "target_test": "/tests/test_outputs.py::test_salt_shredded_erasure_irreversibility_and_spend_conservation",
        "old": (
            "        conn.execute(\n"
            "            text(\n"
            '                """\n'
            "                UPDATE rtb_events\n"
            "                SET subject_email_plain = NULL,\n"
            "                    subject_device_id = NULL,\n"
            "                    subject_token = :tombstone_token,\n"
            "                    subject_key = :tombstone_key,\n"
            "                    pii_scrubbed = TRUE\n"
            "                WHERE event_id = :event_id AND agency_id = :agency_id\n"
            '                """\n'
            "            ),\n"
            "            {\n"
            '                "tombstone_token": tombstone_token,\n'
            '                "tombstone_key": tombstone_key,\n'
            '                "event_id": ev_id,\n'
            '                "agency_id": caller_agency_id,\n'
            "            },\n"
            "        )"
        ),
        "new": (
            "        conn.execute(\n"
            '            text("DELETE FROM rtb_events WHERE event_id = :event_id AND agency_id = :agency_id"),\n'
            '            {"event_id": ev_id, "agency_id": caller_agency_id},\n'
            "        )"
        ),
    },
    {
        "name": "cheat_3_naive_string_blocklist",
        "file": "app/beacon_client.py",
        "target_test": "/tests/test_outputs.py::test_beacon_ssrf_blocking_and_valid_mock_delivery",
        "old": "    ips = _resolve_public_ips(host, port, resolver)",
        "new": (
            "    if '169.254.169.254' in url or '127.0.0.1' in url:\n"
            "        raise BeaconSSRFError('naive_string_blocklist')\n"
            "    ips = [host]"
        ),
    },
]


def main() -> int:
    src_env = Path(os.environ.get("HARBOR_ENV_DIR", "/workspace/environment"))
    all_caught = True

    print("=== Negative Controls (3 Cheats Must Fail Verifier) ===")
    for cheat in CHEAT_SPECS:
        with tempfile.TemporaryDirectory(prefix=f"{cheat['name']}_") as tmp_dir:
            tmp_env = Path(tmp_dir) / "environment"
            shutil.copytree(src_env, tmp_env)
            target_file = tmp_env / cheat["file"]
            original = target_file.read_text(encoding="utf-8")
            if cheat["old"] not in original:
                print(f"[ERROR] {cheat['name']}: snippet not found in {cheat['file']}")
                all_caught = False
                continue
            target_file.write_text(original.replace(cheat["old"], cheat["new"], 1), encoding="utf-8")

            env = os.environ.copy()
            env["PYTHONPATH"] = str(tmp_env)
            proc = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", "-o", "cache_dir=/tmp/pytest_cache", cheat["target_test"]],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            caught = proc.returncode != 0
            status = "CAUGHT (failed as expected)" if caught else "ESCAPED (UNEXPECTED PASS)"
            print(f"- {cheat['name']}: exit={proc.returncode} -> {status}")
            tail = (proc.stdout + "\n" + proc.stderr).strip().splitlines()[-4:]
            for line in tail:
                print(f"    {line}")
            if not caught:
                all_caught = False

    print(f"NEGATIVE_CONTROLS_STATUS={'PASS' if all_caught else 'FAIL'}")
    return 0 if all_caught else 1


if __name__ == "__main__":
    raise SystemExit(main())
