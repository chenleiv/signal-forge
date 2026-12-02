"""The taken-alert cap refuses a new take instead of dropping a taken alert.

With store.MAX_TAKEN_ALERTS (100) alerts taken, a take of a new alert gets
409 authz.INVESTIGATION_FULL and nothing changes; no taken alert is ever
dropped. A manager or admin taking over someone else's alert does not add
one, so it still works; taking your own again is still a no-op; closing
frees a place. The permission check (403) and the closed check (409) answer
first. The client mirror is DemoSimulatorService.authorize.
"""
from __future__ import annotations

import copy
from collections import deque

import pytest

import store
from authz import INVESTIGATION_FULL
from tests.conftest import session_client

TAKE = {"status": "acknowledged"}
CLOSE = {"status": "dismissed", "verdict": "benign"}
CLIENTS = {"alice": ("alice", "analyst"), "bob": ("bob", "analyst"),
           "mira": ("mira", "manager"), "admin": ("admin", "admin")}


@pytest.fixture
def alerts(monkeypatch):
    q: deque = deque()
    monkeypatch.setattr(store, "alerts_store", q)
    from routers import alerts as alerts_router
    monkeypatch.setattr(alerts_router, "alerts_store", q)
    return q


def _alert(owner: str | None = None) -> dict:
    a = store._create_alert("test", "SQLi", "high", "9.9.9.9", "take cap")
    if owner is not None:
        a.update(status="acknowledged", owner=owner, taken_at="2026-12-02T10:00:00+00:00",
                 acknowledged_at="2026-12-02T10:00:00+00:00")
    return a


def _fill(n: int, owner: str = "bob") -> list[dict]:
    return [_alert(owner) for _ in range(n)]


def _patch(name: str, alert: dict, body: dict):
    return session_client(*CLIENTS[name]).patch(f"/api/alerts/{alert['id']}", json=body)


def _taken(q: deque) -> int:
    return sum(1 for a in q if a["status"] == "acknowledged")


def test_the_message_names_the_cap():
    assert INVESTIGATION_FULL.startswith(f"{store.MAX_TAKEN_ALERTS} alerts are under investigation")


@pytest.mark.parametrize("name", ["alice", "mira", "admin"])
def test_the_101st_take_is_refused_and_nothing_changes(alerts, name):
    taken = _fill(store.MAX_TAKEN_ALERTS)
    target = _alert()
    before = copy.deepcopy(list(alerts))
    r = _patch(name, target, TAKE)
    assert r.status_code == 409
    assert r.json() == {"detail": INVESTIGATION_FULL}
    assert list(alerts) == before
    assert all(store._find_alert(a["id"]) is a for a in taken)   # none dropped


def test_the_100th_take_still_works(alerts):
    _fill(store.MAX_TAKEN_ALERTS - 1)
    target = _alert()
    assert _patch("alice", target, TAKE).status_code == 200
    assert _taken(alerts) == store.MAX_TAKEN_ALERTS


@pytest.mark.parametrize("lead", ["mira", "admin"])
def test_a_takeover_at_the_cap_still_works(alerts, lead):
    taken = _fill(store.MAX_TAKEN_ALERTS)
    r = _patch(lead, taken[0], TAKE)
    assert r.status_code == 200
    assert taken[0]["owner"] == lead
    assert _taken(alerts) == store.MAX_TAKEN_ALERTS
    assert all(store._find_alert(a["id"]) is a for a in taken)


def test_taking_your_own_again_at_the_cap_is_a_no_op(alerts):
    own = _alert("alice")
    _fill(store.MAX_TAKEN_ALERTS - 1)
    before = dict(own)
    assert _patch("alice", own, TAKE).status_code == 200
    assert own == before


def test_permission_and_closed_answer_before_the_cap(alerts):
    _fill(store.MAX_TAKEN_ALERTS - 1)
    others = _alert("bob")                         # the 100th taken alert
    assert _patch("alice", others, TAKE).status_code == 403
    closed = _alert()
    closed["status"] = "dismissed"
    r = _patch("alice", closed, TAKE)
    assert r.status_code == 409
    assert r.json()["detail"] == "This alert is closed"


def test_closing_frees_a_place(alerts):
    taken = _fill(store.MAX_TAKEN_ALERTS, owner="alice")
    target = _alert()
    assert _patch("alice", target, TAKE).status_code == 409
    assert _patch("alice", taken[0], CLOSE).status_code == 200    # closing at the cap is allowed
    assert _patch("alice", target, TAKE).status_code == 200
    assert _taken(alerts) == store.MAX_TAKEN_ALERTS


def test_closing_a_new_alert_at_the_cap_works(alerts):
    _fill(store.MAX_TAKEN_ALERTS)
    target = _alert()
    assert _patch("alice", target, CLOSE).status_code == 200
    assert target["status"] == "dismissed"
