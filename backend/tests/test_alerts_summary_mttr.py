"""Avg time to take (mttr_min) is null when no alert has been taken (acknowledged),
so the UI can show "no data" instead of a misleading "0m"."""
from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta, timezone

import pytest

import store
from tests.conftest import session_client


@pytest.fixture
def alerts(monkeypatch):
    q: deque = deque(maxlen=100)
    monkeypatch.setattr(store, "alerts_store", q)
    from routers import alerts as alerts_router
    monkeypatch.setattr(alerts_router, "alerts_store", q)
    return q


def _alert(status: str = "new", ack_after_min: float | None = None) -> dict:
    created = datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc)
    acked = created + timedelta(minutes=ack_after_min) if ack_after_min is not None else None
    return {
        "id": "ALT-0001", "type": "RepeatedIP", "severity": "high", "status": status,
        "created_at": created.isoformat(),
        "acknowledged_at": acked.isoformat() if acked else None,
    }


def _mttr() -> float | None:
    r = session_client("alice", "analyst").get("/api/alerts/summary")
    assert r.status_code == 200
    return r.json()["mttr_min"]


def test_no_alerts_gives_null(alerts):
    assert _mttr() is None


def test_unacknowledged_and_dismissed_alerts_give_null(alerts):
    alerts.extend([_alert("new"), _alert("dismissed")])
    assert _mttr() is None


def test_one_acknowledged_alert_gives_its_delay(alerts):
    alerts.extend([_alert("new"), _alert("acknowledged", ack_after_min=12)])
    assert _mttr() == 12.0


def test_an_instant_acknowledgment_is_zero_not_null(alerts):
    alerts.append(_alert("acknowledged", ack_after_min=0))
    assert _mttr() == 0.0


def test_mean_over_acknowledged_alerts(alerts):
    alerts.extend([_alert("acknowledged", 10), _alert("acknowledged", 20)])
    assert _mttr() == 15.0
