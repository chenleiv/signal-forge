"""A closed alert stands in the eviction line by its close time, not by its
creation time, so an old alert closed just now keeps its verdict while
older new alerts go first."""
from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta, timezone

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


def _age(alert: dict, minutes: int) -> None:
    alert["created_at"] = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()


def test_an_old_alert_closed_through_the_api_survives_the_next_new_alert(alerts):
    batch = _new(store.MAX_UNTAKEN_ALERTS)
    for i, a in enumerate(batch):                 # oldest first, a minute apart
        _age(a, store.MAX_UNTAKEN_ALERTS - i)
    oldest, second = batch[0], batch[1]
    client = session_client("alice", "analyst")
    r = client.patch(f"/api/alerts/{oldest['id']}",
                     json={"status": "dismissed", "verdict": "benign", "summary": "Known scanner"})
    assert r.status_code == 200

    _new()

    kept = store._find_alert(oldest["id"])
    assert kept is oldest
    assert (kept["verdict"], kept["summary"]) == ("benign", "Known scanner")
    assert store._find_alert(second["id"]) is None          # the oldest new alert went
    assert sum(1 for a in alerts if not store._is_taken(a)) == store.MAX_UNTAKEN_ALERTS


def test_closed_alerts_go_in_the_order_they_were_closed(alerts):
    batch = _new(store.MAX_UNTAKEN_ALERTS)
    now = datetime.now(timezone.utc)
    for i, a in enumerate(batch):
        a["status"] = "dismissed"
        # The newest-created alert was closed first.
        a["closed_at"] = (now - timedelta(minutes=i)).isoformat()
    first_closed = batch[-1]
    _new()
    assert store._find_alert(first_closed["id"]) is None
    assert store._find_alert(batch[0]["id"]) is batch[0]


def test_eviction_keeps_the_list_newest_created_first(alerts):
    batch = _new(store.MAX_UNTAKEN_ALERTS)
    batch[0]["status"] = "dismissed"
    batch[0]["closed_at"] = datetime.now(timezone.utc).isoformat()
    _new(5)
    numbers = [int(a["id"].split("-")[1]) for a in alerts]
    assert numbers == sorted(numbers, reverse=True)


def test_the_taken_cap_is_unchanged(alerts, monkeypatch):
    monkeypatch.setattr(store, "MAX_TAKEN_ALERTS", 2)
    a, b, c = _new(3)
    for x in (a, b, c):
        x.update(status="acknowledged", owner="alice")
        store.keep_taken_within_cap(x)
    taken = [x["id"] for x in alerts if store._is_taken(x)]
    assert taken == [c["id"], b["id"]]
