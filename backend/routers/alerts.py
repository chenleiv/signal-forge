from __future__ import annotations
from collections import Counter
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from database import get_db
from rate_limit import READ_LIMIT, WRITE_LIMIT, limiter
from authz import INVESTIGATION_FULL, check_alert_patch, check_alert_work
from schemas import AlertPatch
from store import alerts_store, _blocked_ips, _find_alert, keep_taken_within_cap, taken_cap_reached, verify_token
from routers.incidents import build_incident_for_ip
from users import CurrentUser

router = APIRouter()


@router.get("/api/alerts")
@limiter.limit(READ_LIMIT)
async def get_alerts(request: Request, include_dismissed: bool = False, _=Depends(verify_token)):
    if include_dismissed:
        return list(alerts_store)
    return [a for a in alerts_store if a["status"] != "dismissed"]


@router.patch("/api/alerts/{alert_id}")
@limiter.limit(WRITE_LIMIT)
async def patch_alert(request: Request, alert_id: str, body: AlertPatch, user: CurrentUser = Depends(verify_token)):
    # No await between the check and the write: on the single worker the
    # event loop runs them as one step, so two takes cannot both pass.
    alert = _find_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    check_alert_patch(user, alert, expects_owner=body.expects_owner, expected_owner=body.expected_owner)
    if body.status == "dismissed":
        # Close: dismissed stays the closed state. The verdict and summary
        # are optional for API clients (the UI always sends a verdict).
        alert["status"] = "dismissed"
        alert["verdict"] = body.verdict
        alert["summary"] = body.summary
        alert["closed_by"] = user.username
        alert["closed_at"] = datetime.now(timezone.utc).isoformat()
        return alert
    # Take: "acknowledged" is the API value. Taking your own alert again
    # changes nothing; a manager or admin taking over becomes the owner.
    # A new take with MAX_TAKEN_ALERTS already taken is refused, so no taken
    # alert is dropped silently; a takeover does not add one.
    if alert.get("status") != "acknowledged" and taken_cap_reached():
        raise HTTPException(status_code=409, detail=INVESTIGATION_FULL)
    if alert.get("owner") != user.username:
        now = datetime.now(timezone.utc).isoformat()
        alert["status"] = "acknowledged"
        alert["owner"] = user.username
        alert["taken_at"] = now
        # First take only, so a takeover does not reset Avg time to take.
        if not alert.get("acknowledged_at"):
            alert["acknowledged_at"] = now
        keep_taken_within_cap(alert)
    return alert


@router.get("/api/alerts/summary")
@limiter.limit(READ_LIMIT)
async def get_alerts_summary(request: Request, _=Depends(verify_token)):
    active = [a for a in alerts_store if a["status"] != "dismissed"]
    critical_count = sum(1 for a in active if a["severity"] == "critical")

    # Avg time to take: mean minutes from creation to the first take
    # (acknowledged_at). None when no alert has been taken: "no data" must
    # not read as "taken instantly".
    deltas: list[float] = []
    for a in alerts_store:
        if not a.get("acknowledged_at"):
            continue
        try:
            created = datetime.fromisoformat(a["created_at"])
            ack_dt  = datetime.fromisoformat(a["acknowledged_at"])
            deltas.append((ack_dt - created).total_seconds() / 60)
        except Exception:
            pass
    mttr_min = round(sum(deltas) / len(deltas), 1) if deltas else None

    type_counts = Counter(a["type"] for a in active)
    top_attack = type_counts.most_common(1)[0][0] if type_counts else "None"

    return {
        "active_threats": len(active),
        "critical_alerts": critical_count,
        "mttr_min": mttr_min,
        "top_attack_type": top_attack,
        "blocked_indicators": len(_blocked_ips),
    }


@router.post("/api/alerts/{alert_id}/case")
@limiter.limit(WRITE_LIMIT)
async def create_case_from_alert(
    request: Request, alert_id: str,
    db: Optional[AsyncSession] = Depends(get_db), user: CurrentUser = Depends(verify_token)
):
    alert = _find_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    # Same rule as Take and Close: anyone on an untaken alert, the owner, a
    # manager or an admin on a taken one (403), nobody on a closed one (409).
    check_alert_work(user, alert)
    ip = alert.get("ip")
    if not ip:
        raise HTTPException(status_code=400, detail="Alert has no associated IP")
    return await build_incident_for_ip(ip, db, user)
