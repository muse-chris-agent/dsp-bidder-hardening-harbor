"""Ad-beacon HTTP dispatcher module (M1 vulnerable baseline).

Baseline intentionally lacks SSRF DNS/IP validation, redirect checks, agency ACL
enforcement, and GPP/CCPA consent checks.
"""

from __future__ import annotations

import os
import urllib.request
from typing import Any, Callable

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.clock import VirtualClock, default_clock


class BeaconSSRFError(PermissionError):
    """Raised when a beacon URL targets a blocked SSRF destination."""


def parse_trusted_mock_endpoints(raw: str | None = None) -> set[tuple[str, int]]:
    """Parse comma-separated host:port mock ad-beacon endpoints from env or arg."""
    text_val = raw if raw is not None else os.environ.get("TRUSTED_MOCK_BEACON_ENDPOINTS", "")
    endpoints: set[tuple[str, int]] = set()
    for token in text_val.split(","):
        item = token.strip()
        if not item or ":" not in item:
            continue
        host, port_str = item.rsplit(":", 1)
        host = host.strip().lower()
        if host and port_str.isdigit():
            endpoints.add((host, int(port_str)))
    return endpoints


def validate_beacon_url(
    url: str,
    resolver: Callable[..., Any] | None = None,  # noqa: ARG001
    allowed_mock_endpoints: set[tuple[str, int]] | None = None,  # noqa: ARG001
) -> dict[str, Any]:
    """M1 vulnerable baseline: permits every URL without scheme, DNS, or IP checks."""
    return {
        "allowed": True,
        "url": url,
        "connect_host": None,
        "connect_port": None,
        "host_header": None,
        "resolved_ip": None,
        "is_mock": False,
    }


def dispatch_beacon(
    conn: Connection,
    caller_agency_id: str,
    deal_id: str,
    auction_id: str,
    url: str,
    gpp_string: str | None,  # noqa: ARG001
    jurisdiction: str,  # noqa: ARG001
    gpc_signal: bool = False,  # noqa: ARG001
    clock: VirtualClock | None = None,
    resolver: Callable[..., Any] | None = None,  # noqa: ARG001
    allowed_mock_endpoints: set[tuple[str, int]] | None = None,  # noqa: ARG001
    timeout: float = 3.0,
) -> dict[str, Any]:
    """M1 vulnerable baseline: fetches any beacon URL directly with auto-redirects."""
    clk = clock or default_clock()
    status = "error"
    http_status: int | None = None
    reason = ""
    body_preview = ""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310
            http_status = int(resp.status)
            body_preview = resp.read(256).decode("utf-8", errors="replace")
            status = "delivered" if 200 <= http_status < 400 else "error"
            reason = "delivered_unvalidated"
    except Exception as exc:  # noqa: BLE001
        status = "error"
        reason = f"fetch_error:{type(exc).__name__}"

    conn.execute(
        text(
            """
            INSERT INTO beacon_deliveries (
                agency_id, deal_id, auction_id, target_url,
                resolved_ip, status, http_status, reason, created_at
            ) VALUES (
                :agency_id, :deal_id, :auction_id, :target_url,
                NULL, :status, :http_status, :reason, :created_at
            )
            """
        ),
        {
            "agency_id": caller_agency_id,
            "deal_id": deal_id,
            "auction_id": auction_id,
            "target_url": url,
            "status": status,
            "http_status": http_status,
            "reason": reason,
            "created_at": clk.now(),
        },
    )
    return {
        "status": status,
        "http_status": http_status,
        "reason": reason,
        "resolved_ip": None,
        "body_preview": body_preview,
    }
