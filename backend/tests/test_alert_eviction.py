"""Alerts live only in memory. When the store is full, the oldest new or
dismissed alert goes; a taken (acknowledged) alert stays, up to
MAX_TAKEN_ALERTS, past which the oldest taken alert goes."""
from __future__ import annotations

from collections import deque

import pytest

import store
from tests.conftest import session_client


@pytest.fixture
def alerts(monkeypatch):
    q: deque = deque()
    monkeypatch.setattr(store, "alerts_store", q)
    from routers import alerts as alerts_router
    monkeypatch.setattr(alerts_router, "alerts_store", q)
    return q


def _new(n: int = 1) -> list[dict]:
    return [store._create_alert("test", "SQLi", "high", "9.9.9.9", "eviction") for _ in range(n)]


def _take(alert: dict, owner: str = "alice") -> None:
    alert.update(status="acknowledged", owner=owner)
    store.keep_taken_within_cap(alert)


def _ids(q: deque) -> list[str]:
    return [a["id"] for a in q]


def test_a_full_store_keeps_its_limit_of_untaken_alerts(alerts):
    _new(store.MAX_UNTAKEN_ALERTS + 30)
    assert len(alerts) == store.MAX_UNTAKEN_ALERTS


def test_a_taken_alert_survives_many_newer_alerts(alerts):
    taken = _new()[0]
    _take(taken)
    _new(store.MAX_UNTAKEN_ALERTS + 50)
    assert store._find_alert(taken["id"]) is taken
    assert len(alerts) == store.MAX_UNTAKEN_ALERTS + 1


def test_the_oldest_untaken_alert_goes_first(alerts):
    first, second, *_ = _new(store.MAX_UNTAKEN_ALERTS)
    _take(first)
    newest = _new(2)[-1]                                    # 99 untaken + 2: one must go
    assert store._find_alert(first["id"]) is first          # taken: kept
    assert store._find_alert(second["id"]) is None          # oldest untaken: gone
    assert store._find_alert(newest["id"]) is newest


def test_dismissed_alerts_are_evicted_like_new_ones(alerts):
    oldest, *_ = _new(store.MAX_UNTAKEN_ALERTS)
    oldest["status"] = "dismissed"
    _new()
    assert store._find_alert(oldest["id"]) is None


def test_order_stays_newest_first_after_evictions(alerts):
    batch = _new(store.MAX_UNTAKEN_ALERTS)
    _take(batch[10]); _take(batch[50])
    _new(40)
    numbers = [int(i.split("-")[1]) for i in _ids(alerts)]   # ids grow with time
    assert numbers == sorted(numbers, reverse=True)


def test_the_taken_cap_evicts_the_oldest_taken_alert(alerts, monkeypatch):
    monkeypatch.setattr(store, "MAX_TAKEN_ALERTS", 3)
    a, b, c, d = _new(4)
    for x in (b, c, d):
        _take(x)
    _take(a)                                  # the oldest alert, taken last: kept
    taken = [x["id"] for x in alerts if x["status"] == "acknowledged"]
    assert len(taken) == 3
    assert b["id"] not in taken               # the oldest of the others went
    assert a["id"] in taken


def test_summary_and_lists_count_kept_alerts(alerts):
    batch = _new(store.MAX_UNTAKEN_ALERTS)
    _take(batch[-1]); _take(batch[-2])
    batch[0]["status"] = "dismissed"
    _new(30)
    client = session_client("alice", "analyst")
    every = client.get("/api/alerts", params={"include_dismissed": "true"}).json()
    active = client.get("/api/alerts").json()
    summary = client.get("/api/alerts/summary").json()
    assert len(every) == store.MAX_UNTAKEN_ALERTS + 2
    assert len(active) == len([a for a in alerts if a["status"] != "dismissed"])
    assert summary["active_threats"] == len(active)
    assert sum(1 for a in active if a["status"] == "acknowledged") == 2
