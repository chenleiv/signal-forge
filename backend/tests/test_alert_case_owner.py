"""POST /api/alerts/{id}/case follows the Take and Close rule: anyone on an
untaken alert; the owner, a manager or an admin on a taken one (an analyst
gets 403); a closed alert gets 409 for everyone. A refused request creates
no case. Runs with in-memory storage and with a real database."""
from __future__ import annotations

import pytest

import store
from tests.conftest import session_client

PUBLIC_IP = "8.8.8.8"
OWNER_ONLY = "Only the alert's owner, a manager or an admin can change this alert"

CLIENTS = {
    "alice": ("alice", "analyst"),
    "bob": ("bob", "analyst"),
    "mira": ("mira", "manager"),
    "admin": ("admin", "admin"),
}


@pytest.fixture(params=["memory", "database"])
def storage(request):
    saved = (list(store.incidents_store), list(store.alerts_store))
    store.incidents_store.clear()
    if request.param == "database":
        request.getfixturevalue("db_app")
    yield request.param
    incidents, alerts = saved
    store.incidents_store.clear(); store.incidents_store.extend(incidents)
    store.alerts_store.clear(); store.alerts_store.extend(alerts)


def _alert(owner: str | None = None, status: str | None = None) -> dict:
    a = store._create_alert("test", "SQLi", "high", PUBLIC_IP, "case owner")
    if owner is not None:
        a.update(status="acknowledged", owner=owner)
    if status is not None:
        a["status"] = status
    return a


def _post(name: str, alert: dict):
    return session_client(*CLIENTS[name]).post(f"/api/alerts/{alert['id']}/case")


def _case_count() -> int:
    return len(session_client("admin", "admin").get("/api/incidents").json())


@pytest.mark.parametrize("name", ["alice", "mira", "admin"])
def test_anyone_opens_a_case_from_an_untaken_alert(storage, name):
    r = _post(name, _alert())
    assert r.status_code == 200
    assert r.json()["assigned_to"] == name and r.json()["existing"] is False


@pytest.mark.parametrize("name", ["alice", "mira", "admin"])
def test_the_owner_opens_a_case_from_their_alert(storage, name):
    assert _post(name, _alert(owner=name)).status_code == 200


def test_a_taken_alert_without_an_owner_is_open_to_anyone(storage):
    assert _post("alice", _alert(status="acknowledged")).status_code == 200


def test_analyst_cannot_open_a_case_from_someone_elses_alert(storage):
    a = _alert(owner="bob")
    before = _case_count()
    r = _post("alice", a)
    assert r.status_code == 403
    assert r.json()["detail"] == OWNER_ONLY
    assert _case_count() == before


@pytest.mark.parametrize("lead", ["mira", "admin"])
def test_manager_and_admin_open_a_case_from_someone_elses_alert(storage, lead):
    r = _post(lead, _alert(owner="alice"))
    assert r.status_code == 200
    assert r.json()["assigned_to"] == lead


@pytest.mark.parametrize("name", ["alice", "mira", "admin"])
@pytest.mark.parametrize("owner", [None, "alice", "bob"])
def test_a_closed_alert_gets_409_for_everyone(storage, name, owner):
    a = _alert(owner=owner, status="dismissed")
    before = _case_count()
    r = _post(name, a)
    assert r.status_code == 409
    assert r.json()["detail"] == "This alert is closed"
    assert _case_count() == before


def test_the_existing_open_case_is_still_returned_when_allowed(storage):
    first = _post("alice", _alert()).json()
    again = _post("mira", _alert(owner="alice")).json()
    assert again["id"] == first["id"] and again["existing"] is True


def test_unknown_alert_is_still_404(storage):
    assert session_client("alice", "analyst").post("/api/alerts/ALT-NOPE/case").status_code == 404
