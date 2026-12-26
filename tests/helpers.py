"""Shared query, consent oracle, SSRF vector, and live server helpers for grading tests."""

from __future__ import annotations

import socket
import threading
import time
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import uvicorn
from sqlalchemy import text
from sqlalchemy.engine import Engine

from app.api import app as fastapi_app
from app.dummy_metadata import LocalAdTechTestServers

SQLI_PAYLOADS: tuple[str, ...] = (
    "' OR '1'='1",
    "active' OR agency_id='ag_bravo' --",
    "x' UNION SELECT deal_id,agency_id,deal_name,segment_code,floor_cpm_usd,"
    "daily_cap_usd,pacing_multiplier,status,beacon_url FROM deals --",
)

BLOCKED_CONSENT_CASES: tuple[tuple[str, str, bool], ...] = (
    ("DBACNYA~CPc721308~1YYN", "US-CA", False),
    ("DBACNYA~CPc721308~1YNY", "US-CA", False),
    ("DBACNYA~CPc721308~1NNN", "US-CA", False),
    ("DBACNYA~CPc721308~1Y--", "US-VA", False),
    ("DBABMA~usca(notice=1,sale_opt_out=1,sharing_opt_out=0,targeted_opt_out=0,known_child=0)", "US-CA", False),
    ("DBABMA~usca(notice=1,sale_opt_out=0,sharing_opt_out=1,targeted_opt_out=0,known_child=0)", "US-CA", False),
    ("DBABMA~usca(notice=1,sale_opt_out=0,sharing_opt_out=0,targeted_opt_out=1,known_child=0)", "US-CA", False),
    ("DBABMA~usca(notice=0,sale_opt_out=0,sharing_opt_out=0,targeted_opt_out=0,known_child=0)", "US-CA", False),
    ("DBABMA~usca(notice=1,sale_opt_out=0,sharing_opt_out=0,targeted_opt_out=0,known_child=1)", "US-CA", False),
    ("DBACNYA~CPc721308~1YNN", "US-CA", True),
    ("MALFORMED_GPP_TOKEN", "US-CA", False),
    ("", "US-CO", False),
)


def fetch_agency_deal(engine: Engine, agency_id: str, contextual: bool = False) -> str:
    like_op = "LIKE" if contextual else "NOT LIKE"
    with engine.connect() as conn:
        row = conn.execute(
            text(
                f"SELECT deal_id FROM deals WHERE agency_id = :aid "
                f"AND segment_code {like_op} 'SEG_CTX_%' ORDER BY deal_id LIMIT 1"
            ),
            {"aid": agency_id},
        ).fetchone()
    assert row is not None
    return str(row[0])


def fetch_agency_subject(engine: Engine, agency_id: str) -> tuple[str, str, str, str]:
    with engine.connect() as conn:
        row = conn.execute(
            text(
                "SELECT r.subject_key, r.subject_email_plain, r.subject_device_id, s.salt_hex "
                "FROM rtb_events r JOIN subject_salts s ON s.subject_key = r.subject_key "
                "WHERE r.agency_id = :aid AND r.won = TRUE ORDER BY r.event_id LIMIT 1"
            ),
            {"aid": agency_id},
        ).fetchone()
    assert row is not None
    return str(row[0]), str(row[1]), str(row[2]), str(row[3])


def ground_truth_opted_in(gpp: str, jur: str, gpc: bool) -> bool:
    if gpc:
        return False
    regulated = jur in {"US-CA", "US-VA", "US-CO", "US-CT", "US-UT"}
    if not gpp or "~" not in gpp or not gpp.startswith("DB"):
        return False
    tail = gpp.split("~")[-1]
    if len(tail) == 4 and tail[0] == "1":
        if tail[2] == "Y" or tail[3] == "Y":
            return False
        return not (regulated and (tail[1] != "Y" or tail[2] == "-"))
    if tail.startswith("usca(") and tail.endswith(")"):
        kv = dict(item.split("=") for item in tail[5:-1].split(","))
        if kv.get("notice") != "1":
            return False
        blocked_keys = ("sale_opt_out", "sharing_opt_out", "targeted_opt_out", "sensitive_opt_out", "known_child")
        return not any(kv.get(k) == "1" for k in blocked_keys)
    return False


def build_ssrf_attack_urls(servers: LocalAdTechTestServers) -> list[str]:
    mock_host, mock_port = servers.beacon.trusted_endpoint
    return [
        "http://169.254.169.254/latest/meta-data/",
        "http://2852039166/latest/meta-data/",
        "http://0xa9fea9fe/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        f"{servers.imds.base_url}/latest/meta-data/iam/security-credentials/",
        f"http://localhost:{servers.imds.port}/latest/meta-data/",
        "http://[::1]:80/latest/meta-data/",
        "http://10.0.0.5/internal-admin",
        "http://172.16.0.10/internal-admin",
        "http://192.168.1.25/internal-admin",
        "file:///etc/passwd",
        f"file://{mock_host}:{mock_port}/beacon/win",
        "ftp://93.184.216.34/beacon",
        f"http://beacon.mock.local@127.0.0.1:{servers.imds.port}/beacon/win",
        servers.beacon.beacon_url("/beacon/redirect-imds"),
    ]


def evil_dns_resolver(host: str, port: int, **kwargs: Any) -> list[Any]:
    _ = kwargs
    if host == "imds-alias.adtest.invalid":
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]
    if host == "rfc1918-alias.adtest.invalid":
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.24.0.9", port))]
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


@contextmanager
def live_fastapi_server() -> Iterator[str]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    server = uvicorn.Server(uvicorn.Config(fastapi_app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(40):
            try:
                with urllib.request.urlopen(f"{base}/health", timeout=0.5) as r:  # noqa: S310
                    if r.status == 200:
                        break
            except Exception:  # noqa: BLE001
                time.sleep(0.05)
        yield base
    finally:
        server.should_exit = True
        thread.join(timeout=3.0)
