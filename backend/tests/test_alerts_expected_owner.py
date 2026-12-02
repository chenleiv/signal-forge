"""The optional `expected_owner` on PATCH /api/alerts/{id} (Take and Close).
It is the owner the caller saw (null: unowned). Sent and different from the
alert's owner: 409 and nothing changes. Left out: the old behavior. The
permission check runs first, so an analyst on someone else's alert still
gets 403, and a closed alert still gets its own 409."""
from __future__ import annotations

import copy
from collections import deque

import pytest

import store
from tests.conftest import session_client

TAKE = {"status": "acknowledged"}
CLOSE = {"status": "dismissed", "verdict": "benign", "summary": "Scanner noise"}
OWNER_CHANGED = "This alert's owner changed since you loaded it"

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


def _alert(owner: str | None = None, status: str | None = None) -> dict:
    a = store._create_alert("test", "SQLi", "high", "9.9.9.9", "expected owner")
    if owner is not None:
        a.update(status="acknowledged", owner=owner,
                 taken_at="2026-11-30T10:00:00+00:00", acknowledged_at="2026-11-30T10:00:00+00:00")
    if status is not None:
        a["status"] = status
    return a


def _patch(name: str, alert: dict, body: dict):
    return session_client(*CLIENTS[name]).patch(f"/api/alerts/{alert['id']}", json=body)


# ── Match: the change goes through ───────────────────────────

@pytest.mark.parametrize("name", ["alice", "mira", "admin"])
@pytest.mark.parametrize("action", [TAKE, CLOSE])
def test_null_matches_an_unowned_alert(alerts, name, action):
    a = _alert()
    assert _patch(name, a, {**action, "expected_owner": None}).status_code == 200
    assert a["status"] == action["status"]


@pytest.mark.parametrize("action", [TAKE, CLOSE])
def test_analyst_matches_their_own_alert(alerts, action):
    a = _alert(owner="alice")
    assert _patch("alice", a, {**action, "expected_owner": "alice"}).status_code == 200
    assert a["status"] == action["status"]


@pytest.mark.parametrize("lead", ["mira", "admin"])
def test_lead_takes_over_when_the_owner_matches(alerts, lead):
    a = _alert(owner="alice")
    r = _patch(lead, a, {**TAKE, "expected_owner": "alice"})
    assert r.status_code == 200
    assert r.json()["owner"] == lead


@pytest.mark.parametrize("lead", ["mira", "admin"])
def test_lead_closes_when_the_owner_matches(alerts, lead):
    a = _alert(owner="alice")
    assert _patch(lead, a, {**CLOSE, "expected_owner": "alice"}).status_code == 200
    assert (a["status"], a["closed_by"], a["verdict"]) == ("dismissed", lead, "benign")


def test_a_taken_alert_without_an_owner_matches_null(alerts):
    a = _alert(status="acknowledged")          # legacy: taken, no owner
    assert a.get("owner") is None
    r = _patch("alice", a, {**TAKE, "expected_owner": None})
    assert r.status_code == 200
    assert r.json()["owner"] == "alice"


# ── Mismatch: 409 and nothing changes ────────────────────────

@pytest.mark.parametrize("lead", ["mira", "admin"])
@pytest.mark.parametrize("action", [TAKE, CLOSE])
def test_lead_who_saw_it_unowned_gets_409_on_a_taken_alert(alerts, lead, action):
    a = _alert(owner="alice")
    before = copy.deepcopy(a)
    r = _patch(lead, a, {**action, "expected_owner": None})
    assert r.status_code == 409
    assert r.json()["detail"] == OWNER_CHANGED
    assert store._find_alert(a["id"]) == before


@pytest.mark.parametrize("lead", ["mira", "admin"])
@pytest.mark.parametrize("action", [TAKE, CLOSE])
def test_lead_who_saw_another_owner_gets_409(alerts, lead, action):
    a = _alert(owner="bob")
    before = copy.deepcopy(a)
    r = _patch(lead, a, {**action, "expected_owner": "alice"})
    assert r.status_code == 409
    assert r.json()["detail"] == OWNER_CHANGED
    assert store._find_alert(a["id"]) == before


@pytest.mark.parametrize("name", ["alice", "mira", "admin"])
@pytest.mark.parametrize("action", [TAKE, CLOSE])
def test_an_owner_named_on_an_unowned_alert_gets_409(alerts, name, action):
    a = _alert()
    before = copy.deepcopy(a)
    r = _patch(name, a, {**action, "expected_owner": "bob"})
    assert r.status_code == 409
    assert store._find_alert(a["id"]) == before


def test_analyst_whose_own_alert_was_taken_over_gets_403_not_409(alerts):
    # The permission check runs first: alice may no longer change it.
    a = _alert(owner="mira")
    before = copy.deepcopy(a)
    r = _patch("alice", a, {**CLOSE, "expected_owner": "alice"})
    assert r.status_code == 403
    assert store._find_alert(a["id"]) == before


def test_analyst_who_already_took_it_elsewhere_gets_409(alerts):
    a = _alert(owner="alice")
    before = copy.deepcopy(a)
    r = _patch("alice", a, {**CLOSE, "expected_owner": None})
    assert r.status_code == 409
    assert store._find_alert(a["id"]) == before


# ── The second-analyst race stays 403 ────────────────────────

def test_second_analyst_still_gets_403(alerts):
    a = _alert()
    assert _patch("alice", a, {**TAKE, "expected_owner": None}).status_code == 200
    r = _patch("bob", a, {**TAKE, "expected_owner": None})
    assert r.status_code == 403
    assert r.json()["detail"] == "Only the alert's owner, a manager or an admin can change this alert"
    assert a["owner"] == "alice"


# ── A closed alert keeps its own 409 ─────────────────────────

@pytest.mark.parametrize("name", ["alice", "mira", "admin"])
@pytest.mark.parametrize("expected", [None, "alice"])
@pytest.mark.parametrize("action", [TAKE, CLOSE])
def test_a_closed_alert_is_closed_whatever_the_expected_owner(alerts, name, expected, action):
    a = _alert(owner="alice", status="dismissed")
    before = copy.deepcopy(a)
    r = _patch(name, a, {**action, "expected_owner": expected})
    assert r.status_code == 409
    assert r.json()["detail"] == "This alert is closed"
    assert store._find_alert(a["id"]) == before


# ── Absent: the old behavior ─────────────────────────────────

@pytest.mark.parametrize("lead", ["mira", "admin"])
@pytest.mark.parametrize("action", [TAKE, CLOSE])
def test_without_the_field_a_lead_still_changes_someone_elses_alert(alerts, lead, action):
    a = _alert(owner="alice")
    assert _patch(lead, a, action).status_code == 200
    assert a["status"] == action["status"]


def test_without_the_field_an_analyst_still_takes_a_new_alert(alerts):
    a = _alert()
    r = _patch("alice", a, TAKE)
    assert r.status_code == 200
    assert r.json()["owner"] == "alice"


# ── Shape: 422 ───────────────────────────────────────────────

@pytest.mark.parametrize("value", [1, True, ["alice"], {"u": "alice"}, "x" * 65])
def test_an_invalid_expected_owner_is_422(alerts, value):
    a = _alert()
    before = copy.deepcopy(a)
    r = _patch("alice", a, {**TAKE, "expected_owner": value})
    assert r.status_code == 422
    assert store._find_alert(a["id"]) == before
