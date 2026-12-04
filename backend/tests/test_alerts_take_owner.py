"""Take an alert with an owner (PATCH /api/alerts/{id} with status
"acknowledged"). An analyst takes a new alert or their own; only a manager
or an admin changes an alert someone else owns; a dismissed alert is closed
(409); demo mode refuses every write (403)."""
from __future__ import annotations

from collections import deque

import pytest

import main
import store
from tests.conftest import session_client

TAKE = {"status": "acknowledged"}
DISMISS = {"status": "dismissed"}

CLIENTS = {
    "alice": ("alice", "analyst"),
    "bob": ("bob", "analyst"),
    "mira": ("mira", "manager"),
    "admin": ("admin", "admin"),
}


@pytest.fixture
def alerts(monkeypatch):
    q: deque = deque()
    monkeypatch.setattr(store, "alerts_store", q)
    from routers import alerts as alerts_router
    monkeypatch.setattr(alerts_router, "alerts_store", q)
    return q


def _client(name: str):
    return session_client(*CLIENTS[name])


def _alert(owner: str | None = None, status: str | None = None) -> dict:
    a = store._create_alert("test", "SQLi", "high", "9.9.9.9", "take")
    if owner is not None:
        a.update(status="acknowledged", owner=owner,
                 taken_at="2026-11-30T10:00:00+00:00", acknowledged_at="2026-11-30T10:00:00+00:00")
    if status is not None:
        a["status"] = status
    return a


def _patch(name: str, alert: dict, body: dict):
    return _client(name).patch(f"/api/alerts/{alert['id']}", json=body)


def test_analyst_takes_a_new_alert(alerts):
    a = _alert()
    r = _patch("alice", a, TAKE)
    assert r.status_code == 200
    body = r.json()
    assert (body["status"], body["owner"]) == ("acknowledged", "alice")
    assert body["taken_at"] and body["acknowledged_at"] == body["taken_at"]


def test_analyst_takes_their_own_alert_again_and_nothing_changes(alerts):
    a = _alert(owner="alice")
    before = dict(a)
    r = _patch("alice", a, TAKE)
    assert r.status_code == 200
    assert store._find_alert(a["id"]) == before


def test_analyst_dismisses_their_own_alert(alerts):
    a = _alert(owner="alice")
    assert _patch("alice", a, DISMISS).status_code == 200
    assert a["status"] == "dismissed"
    assert a["owner"] == "alice"                       # kept for the record


@pytest.mark.parametrize("body", [TAKE, DISMISS])
def test_analyst_cannot_change_someone_elses_alert(alerts, body):
    a = _alert(owner="bob")
    before = dict(a)
    r = _patch("alice", a, body)
    assert r.status_code == 403
    assert r.json()["detail"] == "Only the alert's owner, a manager or an admin can change this alert"
    assert store._find_alert(a["id"]) == before


@pytest.mark.parametrize("lead", ["mira", "admin"])
def test_manager_and_admin_take_over_and_first_take_time_stays(alerts, lead):
    a = _alert(owner="alice")
    r = _patch(lead, a, TAKE)
    assert r.status_code == 200
    body = r.json()
    assert body["owner"] == lead
    assert body["taken_at"] != "2026-11-30T10:00:00+00:00"
    assert body["acknowledged_at"] == "2026-11-30T10:00:00+00:00"


@pytest.mark.parametrize("lead", ["mira", "admin"])
def test_manager_and_admin_dismiss_someone_elses_alert(alerts, lead):
    a = _alert(owner="alice")
    assert _patch(lead, a, DISMISS).status_code == 200
    assert a["status"] == "dismissed"


@pytest.mark.parametrize("name", ["alice", "mira", "admin"])
@pytest.mark.parametrize("body", [TAKE, DISMISS])
def test_a_dismissed_alert_is_closed_for_everyone(alerts, name, body):
    a = _alert(status="dismissed")
    before = dict(a)
    r = _patch(name, a, body)
    assert r.status_code == 409
    assert r.json()["detail"] == "This alert is closed"
    assert store._find_alert(a["id"]) == before


def test_second_analyst_loses_the_race(alerts):
    a = _alert()
    assert _patch("alice", a, TAKE).status_code == 200
    assert _patch("bob", a, TAKE).status_code == 403
    assert a["owner"] == "alice"


def test_unknown_alert_is_404(alerts):
    assert _client("alice").patch("/api/alerts/ALT-NOPE", json=TAKE).status_code == 404


@pytest.mark.parametrize("body", [TAKE, DISMISS])
def test_demo_mode_refuses_the_write(alerts, monkeypatch, body):
    monkeypatch.setattr(main, "DEMO_MODE", True)
    a = _alert()
    before = dict(a)
    r = _patch("alice", a, body)
    assert r.status_code == 403
    assert r.json()["detail"] == "Read-only demo"
    assert store._find_alert(a["id"]) == before


def test_the_101st_take_is_refused_and_a_takeover_still_works(alerts, monkeypatch):
    """At the taken cap a new take gets 409 with a clear message and nothing
    is evicted (it used to drop the oldest taken alert silently); a manager
    taking over an already taken alert does not add one, so it still works."""
    from authz import INVESTIGATION_FULL
    from rate_limit import limiter
    # 100 takes in a row exceed WRITE_LIMIT, which counts per route (every
    # alert id shares one bucket). This test is about the taken cap only.
    monkeypatch.setattr(limiter, "enabled", False)
    client = _client("alice")
    taken = [_alert() for _ in range(store.MAX_TAKEN_ALERTS)]
    for a in taken:
        assert client.patch(f"/api/alerts/{a['id']}", json=TAKE).status_code == 200
    extra = _alert()

    r = _patch("alice", extra, TAKE)
    assert r.status_code == 409
    assert r.json() == {"detail": INVESTIGATION_FULL}
    assert INVESTIGATION_FULL == "100 alerts are under investigation; close some before taking more"
    assert extra["status"] == "new" and extra.get("owner") is None
    assert all(store._find_alert(a["id"]) is a and a["owner"] == "alice" for a in taken)   # nothing evicted

    r = _patch("mira", taken[0], TAKE)
    assert r.status_code == 200
    assert r.json()["owner"] == "mira"
    assert sum(1 for a in alerts if a["status"] == "acknowledged") == store.MAX_TAKEN_ALERTS
    assert all(store._find_alert(a["id"]) is a for a in taken)
