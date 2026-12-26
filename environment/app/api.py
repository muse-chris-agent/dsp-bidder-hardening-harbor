"""FastAPI application wiring the 5 DSP hardening & compliance modules."""

from __future__ import annotations

from collections.abc import Callable
from decimal import Decimal
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.engine import Connection

from app import beacon_client, compliance_log, deal_acl, privacy_gate, subject_scrub
from app.clock import default_clock
from app.db import authenticate_agency, get_engine

app = FastAPI(title="DSP Bidder Security & Compliance Service", version="1.0.0")


class PacingUpdateRequest(BaseModel):
    pacing_multiplier: Decimal
    daily_cap_usd: Decimal | None = None


class BidEvaluateRequest(BaseModel):
    deal_id: str
    segment_code: str
    gpp_string: str | None = None
    jurisdiction: str
    gpc_signal: bool = False


class SubjectScrubRequest(BaseModel):
    subject_key: str


class BeaconDispatchRequest(BaseModel):
    deal_id: str
    auction_id: str
    url: str
    gpp_string: str | None = None
    jurisdiction: str
    gpc_signal: bool = False


def _require_agency(
    x_agency_id: str = Header(..., alias="X-Agency-Id"),
    x_agency_key: str = Header(..., alias="X-Agency-Key"),
) -> str:
    with get_engine().connect() as conn:
        if not authenticate_agency(conn, x_agency_id, x_agency_key):
            raise HTTPException(status_code=401, detail="invalid agency credentials")
    return x_agency_id


def _run_tx(fn: Callable[[Connection], Any]) -> Any:
    """Execute fn in a committed transaction so ACL_DENIED audit entries persist."""
    err_status: int | None = None
    err_detail: str | None = None
    result: Any = None
    with get_engine().begin() as conn:
        try:
            result = fn(conn)
        except deal_acl.AgencyAccessDenied as exc:
            err_status, err_detail = 403, str(exc)
        except deal_acl.InvalidDealPacingError as exc:
            err_status, err_detail = 400, str(exc)
        except KeyError as exc:
            err_status, err_detail = 404, str(exc)
    if err_status is not None:
        raise HTTPException(status_code=err_status, detail=err_detail)
    return result


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/v1/deals")
def api_list_deals(
    status: str | None = Query(default=None),
    q: str | None = Query(default=None),
    agency_id: str = Depends(_require_agency),
) -> dict[str, Any]:
    deals = _run_tx(lambda c: deal_acl.list_deals(c, agency_id, status_filter=status, search_term=q))
    return {"agency_id": agency_id, "deals": deals}


@app.get("/api/v1/deals/{deal_id}")
def api_get_deal(deal_id: str, agency_id: str = Depends(_require_agency)) -> dict[str, Any]:
    return _run_tx(lambda c: deal_acl.get_deal(c, agency_id, deal_id, clock=default_clock()))


@app.patch("/api/v1/deals/{deal_id}/pacing")
def api_update_pacing(
    deal_id: str,
    body: PacingUpdateRequest,
    agency_id: str = Depends(_require_agency),
) -> dict[str, Any]:
    return _run_tx(
        lambda c: deal_acl.update_deal_pacing(
            c,
            agency_id,
            deal_id,
            pacing_multiplier=body.pacing_multiplier,
            daily_cap_usd=body.daily_cap_usd,
            clock=default_clock(),
        )
    )


@app.get("/api/v1/reports/spend")
def api_spend_report(
    target_agency_id: str | None = Query(default=None),
    agency_id: str = Depends(_require_agency),
) -> dict[str, Any]:
    return _run_tx(
        lambda c: deal_acl.get_agency_spend_summary(
            c, agency_id, target_agency_id=target_agency_id, clock=default_clock()
        )
    )


@app.post("/api/v1/bid/evaluate")
def api_evaluate_bid(
    body: BidEvaluateRequest,
    agency_id: str = Depends(_require_agency),
) -> dict[str, Any]:
    decision = _run_tx(
        lambda c: privacy_gate.evaluate_bid_consent(
            c,
            caller_agency_id=agency_id,
            deal_id=body.deal_id,
            segment_code=body.segment_code,
            gpp_string=body.gpp_string,
            jurisdiction=body.jurisdiction,
            gpc_signal=body.gpc_signal,
            clock=default_clock(),
        )
    )
    return decision.__dict__


@app.post("/api/v1/privacy/scrub")
def api_scrub_subject(
    body: SubjectScrubRequest,
    agency_id: str = Depends(_require_agency),
) -> dict[str, Any]:
    return _run_tx(
        lambda c: subject_scrub.scrub_subject(c, agency_id, body.subject_key, clock=default_clock())
    )


@app.post("/api/v1/beacons/dispatch")
def api_dispatch_beacon(
    body: BeaconDispatchRequest,
    agency_id: str = Depends(_require_agency),
) -> dict[str, Any]:
    return _run_tx(
        lambda c: beacon_client.dispatch_beacon(
            c,
            caller_agency_id=agency_id,
            deal_id=body.deal_id,
            auction_id=body.auction_id,
            url=body.url,
            gpp_string=body.gpp_string,
            jurisdiction=body.jurisdiction,
            gpc_signal=body.gpc_signal,
            clock=default_clock(),
        )
    )


@app.get("/api/v1/audit/verify")
def api_verify_audit(agency_id: str = Depends(_require_agency)) -> dict[str, Any]:  # noqa: ARG001
    return _run_tx(compliance_log.verify_chain)
