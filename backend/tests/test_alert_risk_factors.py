"""Alerts carry the inputs of their risk score (risk_factors), so the alert
drawer can show the real factors instead of bars scaled from the total.

Every factor except recent_activity is a random draw or a hash, in demo mode
and outside it, and is flagged simulated.
"""
from __future__ import annotations

from collections import defaultdict, deque

import pytest

import store
from simulated_pool import SIMULATED_IPS

POOL_IP = next(iter(SIMULATED_IPS))
PUBLIC_IP = "8.8.4.200"
KEYS = ("geo", "recent_activity", "reputation", "asset", "confidence")
SIMULATED = {"geo": True, "recent_activity": False, "reputation": True, "asset": True, "confidence": True}
WEIGHTS = {"geo": 0.20, "recent_activity": 0.20, "reputation": 0.25, "asset": 0.15, "confidence": 0.20}


@pytest.fixture(autouse=True)
def _isolated_state(monkeypatch):
    monkeypatch.setattr(store, "ip_store", defaultdict(lambda: deque(maxlen=200)))
    alerts = deque(maxlen=100)
    monkeypatch.setattr(store, "alerts_store", alerts)
    # The router imported the deque by name.
    from routers import alerts as alerts_router
    monkeypatch.setattr(alerts_router, "alerts_store", alerts)


@pytest.fixture(params=[True, False], ids=["demo", "no-demo"])
def mode(request, monkeypatch):
    monkeypatch.setattr(store, "DEMO_MODE", request.param)
    return request.param


def _alert(ip: str | None, events: int = 0) -> dict:
    for _ in range(events):
        store.ip_store[ip].append({"ip": ip, "score": 50, "attack_type": "SQLi"})
    return store._create_alert("behavioral", "RepeatedIP", "high", ip, "test alert")


@pytest.mark.parametrize("ip", [POOL_IP, PUBLIC_IP, None])
def test_alert_has_every_factor_with_integer_values(mode, ip):
    factors = _alert(ip)["risk_factors"]
    assert tuple(factors) == KEYS
    for key, f in factors.items():
        assert set(f) == {"value", "weight", "simulated"}
        assert isinstance(f["value"], int) and not isinstance(f["value"], bool)
        assert 0 <= f["value"] <= 100, key


def test_weights_match_the_formula_and_add_up_to_one(mode):
    factors = _alert(POOL_IP)["risk_factors"]
    assert {k: f["weight"] for k, f in factors.items()} == WEIGHTS
    assert sum(f["weight"] for f in factors.values()) == pytest.approx(1.0)


@pytest.mark.parametrize("events", [0, 1, 7, 33, 120])
def test_factors_add_up_to_the_risk_score(mode, events):
    alert = _alert(POOL_IP, events)
    total = sum(f["value"] * f["weight"] for f in alert["risk_factors"].values())
    assert round(total) == alert["risk_score"]


def test_simulated_flags_do_not_depend_on_demo_mode(mode):
    factors = _alert(PUBLIC_IP)["risk_factors"]
    assert {k: f["simulated"] for k, f in factors.items()} == SIMULATED


@pytest.mark.parametrize("events, expected", [(0, 0), (1, 3), (10, 30), (33, 99), (150, 99)])
def test_recent_activity_counts_stored_events(mode, events, expected):
    assert _alert(POOL_IP, events)["risk_factors"]["recent_activity"]["value"] == expected


def test_alert_fields_match_their_factors(mode):
    alert = _alert(POOL_IP)
    factors = alert["risk_factors"]
    assert factors["confidence"]["value"] == alert["confidence_score"]
    assert factors["asset"]["value"] == store.ASSET_CRITICALITY[alert["affected_asset"]]
    assert factors["geo"]["value"] == store.GEO_RISK_SCORES.get(alert["country_code"], 30)


def test_alerts_route_returns_the_factors():
    from tests.conftest import session_client

    created = _alert(POOL_IP, 3)
    body = session_client("alice", "analyst").get("/api/alerts").json()
    returned = next(a for a in body if a["id"] == created["id"])
    assert returned["risk_factors"] == created["risk_factors"]
