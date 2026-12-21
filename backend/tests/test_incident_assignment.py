"""Case assignment (PATCH /api/incidents/{id} with assigned_to), in memory
and in a database: Take, Take over, Release and Assign, the optional
expected_assignee check (409 on a stale view), the closed-case rule, and
the order of answers (403 demo, 401, 422, 429, 404, 403, 409)."""
from __future__ import annotations
import asyncio

import pytest
from fastapi.testclient import TestClient

import main
import store
from authz import CASE_ASSIGNEE_CHANGED, CASE_CLOSED
from routers.incidents import build_incident_for_ip
from tests.conftest import session_client
from users import CurrentUser

ASSIGN_DENIED = "Analysts can only take unassigned incidents for themselves"


@pytest.fixture(params=["memory", "database"])
def make_case(request):
    """A factory for open cases assigned to a user (None: unassigned), in the
    storage the test runs with. Documentation addresses only."""
    saved = list(store.incidents_store)
    store.incidents_store.clear()
    query = request.getfixturevalue("db_app") if request.param == "database" else None
    counter = iter(range(60, 250))

    def make(assignee: str | None = "alice", status: str = "open") -> str:
        ip = f"203.0.113.{next(counter)}"
        creator = CurrentUser(username="admin", role="admin")
        if query is None:
            case = asyncio.run(build_incident_for_ip(ip, None, creator))
        else:
            case = query(lambda s: build_incident_for_ip(ip, s, creator))
        admin = session_client("admin", "admin")
        if assignee != "admin":
            assert admin.patch(f"/api/incidents/{case['id']}", json={"assigned_to": assignee}).status_code == 200
        if status != "open":
            assert admin.patch(f"/api/incidents/{case['id']}", json={"status": status}).status_code == 200
        return case["id"]

    yield make
    store.incidents_store.clear(); store.incidents_store.extend(saved)


@pytest.fixture
def alice():
    return session_client("alice", "analyst")


@pytest.fixture
def bob():
    return session_client("bob", "analyst")


@pytest.fixture
def mira():
    return session_client("mira", "manager")


@pytest.fixture
def admin():
    return session_client("admin", "admin")


def _get(client, inc_id: str) -> dict:
    return next(i for i in client.get("/api/incidents").json() if i["id"] == inc_id)


def _assign(client, inc_id: str, **body):
    return client.patch(f"/api/incidents/{inc_id}", json=body)


# ── Take, Take over, Release, Assign ──────────────────────────

def test_take_with_expected_assignee_null(make_case, alice):
    inc = make_case(None)
    r = _assign(alice, inc, assigned_to="alice", expected_assignee=None)
    assert r.status_code == 200, r.text
    assert r.json()["assigned_to"] == "alice"


def test_analyst_releases_own_open_case(make_case, alice):
    inc = make_case("alice")
    r = _assign(alice, inc, assigned_to=None, expected_assignee="alice")
    assert r.status_code == 200, r.text
    assert _get(alice, inc)["assigned_to"] is None


def test_release_keeps_status_and_notes(make_case, alice):
    inc = make_case("alice", status="investigating")
    assert alice.post(f"/api/incidents/{inc}/notes", json={"text": "looked at logs"}).status_code == 200
    assert _assign(alice, inc, assigned_to=None).status_code == 200
    after = _get(alice, inc)
    assert after["status"] == "investigating"
    assert [n["text"] for n in after["notes"]] == ["looked at logs"]   # no automatic note


def test_analyst_cannot_release_someone_elses_case(make_case, alice):
    inc = make_case("bob")
    r = _assign(alice, inc, assigned_to=None, expected_assignee="bob")
    assert (r.status_code, r.json()["detail"]) == (403, ASSIGN_DENIED)
    assert _get(alice, inc)["assigned_to"] == "bob"


def test_analyst_cannot_hand_own_case_to_someone_else(make_case, alice):
    inc = make_case("alice")
    assert _assign(alice, inc, assigned_to="bob", expected_assignee="alice").status_code == 403
    assert _get(alice, inc)["assigned_to"] == "alice"


@pytest.mark.parametrize("lead", ["mira", "admin"])
def test_managers_and_admins_take_over(make_case, lead, request):
    client = request.getfixturevalue(lead)
    inc = make_case("bob")
    r = _assign(client, inc, assigned_to=lead, expected_assignee="bob")
    assert r.status_code == 200, r.text
    assert r.json()["assigned_to"] == lead


@pytest.mark.parametrize("target", ["alice", "mira", "admin", None])
def test_managers_assign_any_active_user_or_no_one(make_case, mira, target):
    inc = make_case("bob")
    r = _assign(mira, inc, assigned_to=target, expected_assignee="bob")
    assert r.status_code == 200, r.text
    assert r.json()["assigned_to"] == target


# ── expected_assignee ─────────────────────────────────────────

def test_stale_expected_assignee_is_409_and_changes_nothing(make_case, alice, mira):
    inc = make_case(None)
    assert _assign(alice, inc, assigned_to="alice").status_code == 200   # alice takes it first
    r = _assign(mira, inc, assigned_to="bob", expected_assignee=None)    # mira still saw it unassigned
    assert (r.status_code, r.json()["detail"]) == (409, CASE_ASSIGNEE_CHANGED)
    assert _get(mira, inc)["assigned_to"] == "alice"


def test_analyst_take_of_a_case_taken_meanwhile_is_403_before_409(make_case, alice):
    """As for alerts: the permission check answers before the conflict."""
    inc = make_case("bob")
    r = _assign(alice, inc, assigned_to="alice", expected_assignee=None)
    assert (r.status_code, r.json()["detail"]) == (403, ASSIGN_DENIED)


def test_expected_assignee_left_out_is_not_checked(make_case, mira):
    inc = make_case("bob")
    assert _assign(mira, inc, assigned_to="alice").status_code == 200


def test_expected_assignee_also_guards_status_changes(make_case, alice):
    inc = make_case("alice")
    r = alice.patch(f"/api/incidents/{inc}", json={"status": "investigating", "expected_assignee": "bob"})
    assert (r.status_code, r.json()["detail"]) == (409, CASE_ASSIGNEE_CHANGED)
    assert _get(alice, inc)["status"] == "open"


def test_expected_status_conflict_answers_before_expected_assignee(make_case, mira):
    inc = make_case("bob")
    r = mira.patch(f"/api/incidents/{inc}", json={
        "assigned_to": "alice", "expected_status": "closed", "expected_assignee": "alice"})
    assert (r.status_code, r.json()["detail"]) == (409, "This case's status changed since you loaded it")


@pytest.mark.parametrize("value", [42, ["alice"], {"u": "alice"}, True, "x" * 101])
def test_invalid_expected_assignee_is_422(make_case, mira, value):
    inc = make_case("bob")
    assert _assign(mira, inc, assigned_to="alice", expected_assignee=value).status_code == 422
    assert _get(mira, inc)["assigned_to"] == "bob"


# ── Closed cases ──────────────────────────────────────────────

def test_analyst_cannot_take_a_closed_case(make_case, alice):
    inc = make_case(None, status="closed")
    r = _assign(alice, inc, assigned_to="alice", expected_assignee=None)
    assert (r.status_code, r.json()["detail"]) == (409, CASE_CLOSED)
    assert _get(alice, inc)["assigned_to"] is None


def test_analyst_cannot_release_a_closed_case(make_case, alice):
    inc = make_case("alice", status="closed")
    r = _assign(alice, inc, assigned_to=None, expected_assignee="alice")
    assert (r.status_code, r.json()["detail"]) == (409, CASE_CLOSED)
    assert _get(alice, inc)["assigned_to"] == "alice"


def test_analyst_cannot_release_and_close_in_one_request(make_case, alice):
    inc = make_case("alice")
    r = alice.patch(f"/api/incidents/{inc}", json={"status": "closed", "assigned_to": None})
    assert (r.status_code, r.json()["detail"]) == (409, CASE_CLOSED)
    after = _get(alice, inc)
    assert (after["status"], after["assigned_to"]) == ("open", "alice")


def test_manager_may_release_and_close_in_one_request(make_case, mira):
    inc = make_case("alice")
    r = mira.patch(f"/api/incidents/{inc}", json={"status": "closed", "assigned_to": None})
    assert r.status_code == 200, r.text


def test_close_and_reopen_keep_the_assignee(make_case, alice):
    inc = make_case("alice")
    closed = alice.patch(f"/api/incidents/{inc}", json={"status": "closed", "verdict": "benign"})
    assert closed.json()["assigned_to"] == "alice"
    reopened = alice.patch(f"/api/incidents/{inc}", json={"status": "open", "expected_status": "closed"})
    assert reopened.json()["assigned_to"] == "alice"


# ── Order of answers ──────────────────────────────────────────

def test_demo_mode_refuses_before_anything_else(monkeypatch):
    monkeypatch.setattr(main, "DEMO_MODE", True)
    r = TestClient(main.app).patch("/api/incidents/INC-NOPE", json={"assigned_to": None})
    assert r.status_code == 403


def test_no_session_is_401_even_with_an_invalid_body():
    r = TestClient(main.app).patch("/api/incidents/INC-NOPE", json={"expected_assignee": 42})
    assert r.status_code == 401


def test_invalid_body_is_422_before_an_unknown_case(admin):
    assert _assign(admin, "INC-NOPE", assigned_to="alice", expected_assignee=42).status_code == 422


def test_unknown_case_is_404(admin):
    assert _assign(admin, "INC-NOPE", assigned_to="alice", expected_assignee=None).status_code == 404


def test_assignment_shares_the_write_limit_and_gets_429(make_case, alice):
    inc = make_case(None)   # its assign PATCH is the first of the 30 (one client IP)
    codes = [_assign(alice, inc, assigned_to="alice", expected_assignee="bob").status_code for _ in range(29)]
    assert set(codes) == {409}
    r = _assign(alice, inc, assigned_to="alice", expected_assignee=None)
    assert r.status_code == 429
    assert r.headers.get("Retry-After")
    assert _get(alice, inc)["assigned_to"] is None
