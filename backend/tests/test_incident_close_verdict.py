"""Closing a case (PATCH /api/incidents/{id}, status closed) with a verdict
and a short summary, in memory and in a database: what is stored, the
summary rules shared with alerts, the order of answers (422 before 404,
403 before 409), the expected_status and already-closed conflicts, and a
reopen that clears the verdict and keeps it as a note."""
from __future__ import annotations
import asyncio

import pytest

import store
from routers.incidents import build_incident_for_ip
from tests.conftest import session_client
from users import CurrentUser

DOC_IP = "203.0.113.40"   # documentation range, never a real address
SUMMARY_MAX = 280


@pytest.fixture(params=["memory", "database"])
def make_case(request):
    """A factory for open cases assigned to a user (None: unassigned), in the
    storage the test runs with. Cases are built with the route's own helper
    so a documentation address can be used."""
    saved = list(store.incidents_store)
    store.incidents_store.clear()
    query = request.getfixturevalue("db_app") if request.param == "database" else None
    counter = iter(range(40, 250))

    def make(assignee: str | None = "alice") -> str:
        ip = f"203.0.113.{next(counter)}"
        creator = CurrentUser(username="admin", role="admin")
        if query is None:
            case = asyncio.run(build_incident_for_ip(ip, None, creator))
        else:
            case = query(lambda s: build_incident_for_ip(ip, s, creator))
        if assignee != "admin":
            r = session_client("admin", "admin").patch(f"/api/incidents/{case['id']}", json={"assigned_to": assignee})
            assert r.status_code == 200, r.text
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


def _close(client, inc_id: str, **body):
    return client.patch(f"/api/incidents/{inc_id}", json={"status": "closed", **body})


# ── What a close stores ───────────────────────────────────────

def test_close_stores_verdict_trimmed_summary_closer_and_time(make_case, alice):
    inc = make_case("alice")
    r = _close(alice, inc, verdict="true_positive", summary="  Confirmed SQLi, blocked at WAF  ")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "closed"
    assert body["verdict"] == "true_positive"
    assert body["summary"] == "Confirmed SQLi, blocked at WAF"
    assert body["closed_by"] == "alice"
    assert body["closed_at"]
    assert _get(alice, inc) | {} == body


def test_new_cases_list_null_close_fields(make_case, alice):
    inc = make_case("alice")
    seen = _get(alice, inc)
    assert (seen["verdict"], seen["summary"], seen["closed_by"], seen["closed_at"]) == (None, None, None, None)


@pytest.mark.parametrize("summary", ["", "   ", None])
def test_blank_or_null_summary_is_stored_as_null(make_case, alice, summary):
    inc = make_case("alice")
    r = _close(alice, inc, verdict="benign", summary=summary)
    assert r.status_code == 200, r.text
    assert r.json()["summary"] is None


def test_close_without_verdict_is_allowed_for_api_clients(make_case, alice):
    inc = make_case("alice")
    r = alice.patch(f"/api/incidents/{inc}", json={"status": "closed"})
    assert r.status_code == 200
    assert r.json()["verdict"] is None and r.json()["closed_by"] == "alice"


def test_closed_by_comes_from_the_session(make_case, alice):
    inc = make_case("alice")
    r = _close(alice, inc, verdict="benign", closed_by="bob")
    assert r.status_code == 422   # unknown fields are refused
    assert _get(alice, inc)["status"] == "open"


# ── Summary rules (shared with alerts) ────────────────────────

def test_summary_limit_is_280_code_points(make_case, alice):
    ok = make_case("alice")
    assert _close(alice, ok, verdict="benign", summary="x" * SUMMARY_MAX).status_code == 200
    too_long = make_case("alice")
    r = _close(alice, too_long, verdict="benign", summary="x" * (SUMMARY_MAX + 1))
    assert r.status_code == 422 and "280" in r.text


def test_an_emoji_counts_as_one_character(make_case, alice):
    inc = make_case("alice")
    r = _close(alice, inc, verdict="benign", summary="\U0001F600" * SUMMARY_MAX)
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("char", ["\n", "\t", "\u0000", "‮", "​", "⁦", " ", " ", "﻿"])
def test_control_format_and_separator_characters_are_refused(make_case, alice, char):
    inc = make_case("alice")
    r = _close(alice, inc, verdict="benign", summary=f"bad{char}text")
    assert r.status_code == 422
    assert _get(alice, inc)["status"] == "open"


def test_zero_width_joiner_is_allowed(make_case, alice):
    inc = make_case("alice")
    family = "\U0001F468‍\U0001F469‍\U0001F467"
    r = _close(alice, inc, verdict="benign", summary=f"ok {family}")
    assert r.status_code == 200 and r.json()["summary"] == f"ok {family}"


def test_raw_summary_over_1000_is_refused_before_trimming(make_case, alice):
    inc = make_case("alice")
    r = _close(alice, inc, verdict="benign", summary=" " * 1001)
    assert r.status_code == 422 and "1000" in r.text


@pytest.mark.parametrize("body", [
    {"status": "investigating", "verdict": "benign"},
    {"status": "open", "summary": "note"},
    {"verdict": "benign"},
    {"assigned_to": "alice", "summary": "x"},
    {"status": "closed", "verdict": "maybe"},
    {"status": "closed", "verdict": 1},
    {"status": "closed", "summary": 5},
    {"status": "closed", "expected_status": "done"},
    {"status": "closed", "expected_status": None},
])
def test_invalid_close_bodies_are_422(make_case, alice, body):
    inc = make_case("alice")
    r = alice.patch(f"/api/incidents/{inc}", json=body)
    assert r.status_code == 422, r.text
    assert _get(alice, inc)["status"] == "open"


# ── Order of answers ──────────────────────────────────────────

def test_invalid_body_is_422_even_for_an_unknown_case(make_case, admin):
    make_case("alice")
    r = admin.patch("/api/incidents/INC-NOPE", json={"status": "closed", "verdict": "maybe"})
    assert r.status_code == 422
    assert admin.patch("/api/incidents/INC-NOPE", json={"status": "closed", "verdict": "benign"}).status_code == 404


def test_analyst_on_someone_elses_case_gets_403_before_any_conflict(make_case, admin, bob):
    inc = make_case("alice")
    assert _close(admin, inc, verdict="benign").status_code == 200
    # Closed, and a stale expected_status: still 403 for a non-assignee.
    r = _close(bob, inc, verdict="benign", expected_status="open")
    assert r.status_code == 403
    assert _get(admin, inc)["closed_by"] == "admin"


def test_analyst_cannot_close_an_unassigned_case(make_case, alice):
    inc = make_case(None)
    assert _close(alice, inc, verdict="benign").status_code == 403


@pytest.mark.parametrize("closer", ["mira", "admin"])
def test_managers_and_admins_close_any_case(make_case, closer):
    inc = make_case("alice")
    client = session_client(closer, "manager" if closer == "mira" else "admin")
    r = _close(client, inc, verdict="false_positive")
    assert r.status_code == 200 and r.json()["closed_by"] == closer


# ── Conflicts ─────────────────────────────────────────────────

def test_closing_a_closed_case_is_409_and_keeps_the_verdict(make_case, alice, mira):
    inc = make_case("alice")
    assert _close(alice, inc, verdict="true_positive", summary="first").status_code == 200
    for client in (alice, mira):
        r = _close(client, inc, verdict="benign", summary="second")
        assert r.status_code == 409 and r.json()["detail"] == "This case is already closed"
    seen = _get(alice, inc)
    assert (seen["verdict"], seen["summary"], seen["closed_by"]) == ("true_positive", "first", "alice")


def test_stale_expected_status_is_409_and_changes_nothing(make_case, alice):
    inc = make_case("alice")
    assert alice.patch(f"/api/incidents/{inc}", json={"status": "contained"}).status_code == 200
    before = _get(alice, inc)
    r = _close(alice, inc, verdict="benign", expected_status="investigating")
    assert r.status_code == 409 and r.json()["detail"] == "This case's status changed since you loaded it"
    assert _get(alice, inc) == before


def test_matching_expected_status_closes(make_case, alice):
    inc = make_case("alice")
    r = _close(alice, inc, verdict="benign", expected_status="open")
    assert r.status_code == 200 and r.json()["verdict"] == "benign"


def test_expected_status_also_guards_other_changes(make_case, alice):
    inc = make_case("alice")
    r = alice.patch(f"/api/incidents/{inc}", json={"status": "investigating", "expected_status": "contained"})
    assert r.status_code == 409
    assert _get(alice, inc)["status"] == "open"


# ── Reopen ────────────────────────────────────────────────────

def test_reopen_clears_the_verdict_and_keeps_it_as_a_note(make_case, alice):
    inc = make_case("alice")
    assert _close(alice, inc, verdict="false_positive", summary="Known scanner").status_code == 200
    closed_at = _get(alice, inc)["closed_at"]
    r = alice.patch(f"/api/incidents/{inc}", json={"status": "investigating", "expected_status": "closed"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "investigating"
    assert (body["verdict"], body["summary"], body["closed_by"], body["closed_at"]) == (None, None, None, None)
    assert len(body["notes"]) == 1
    note = body["notes"][0]
    assert note["author"] == "alice"
    assert note["text"] == (f"Reopened. Previous verdict: False positive. Closed by alice at {closed_at}. "
                            "Summary: Known scanner")
    assert _get(alice, inc) == body


def test_reopen_then_close_again_records_the_new_verdict(make_case, alice):
    inc = make_case("alice")
    assert _close(alice, inc, verdict="false_positive").status_code == 200
    assert alice.patch(f"/api/incidents/{inc}", json={"status": "open"}).status_code == 200
    r = _close(alice, inc, verdict="true_positive", summary="New evidence")
    assert r.status_code == 200
    assert (r.json()["verdict"], r.json()["summary"]) == ("true_positive", "New evidence")
    assert r.json()["notes"][0]["text"].startswith("Reopened. Previous verdict: False positive.")


def test_reopening_a_case_closed_before_verdicts_adds_no_note():
    """A rule-made case created closed (memory only) has no verdict to keep."""
    saved = list(store.incidents_store)
    try:
        store.incidents_store.clear()
        store._create_incident({"attack_type": "SQLi", "threat_level": "high", "region": "US", "ip": DOC_IP})
        inc = store.incidents_store[0]
        inc.update(status="closed", assigned_to="alice")
        alice = session_client("alice", "analyst")
        seen = _get(alice, inc["id"])
        assert (seen["verdict"], seen["closed_by"]) == (None, None)
        r = alice.patch(f"/api/incidents/{inc['id']}", json={"status": "open"})
        assert r.status_code == 200 and r.json()["notes"] == []
    finally:
        store.incidents_store.clear(); store.incidents_store.extend(saved)


def test_other_changes_on_a_closed_case_keep_the_verdict(make_case, admin):
    inc = make_case("alice")
    assert _close(admin, inc, verdict="benign", summary="kept").status_code == 200
    r = admin.patch(f"/api/incidents/{inc}", json={"assigned_to": "bob"})
    assert r.status_code == 200
    assert (r.json()["verdict"], r.json()["summary"]) == ("benign", "kept")
    assert r.json()["notes"] == []


# ── Rate limit ────────────────────────────────────────────────

def test_close_shares_the_write_limit_and_gets_429_with_retry_after(make_case, alice):
    inc = make_case("alice")   # its assign PATCH is the first of the 30 (one client IP)
    codes = [alice.patch(f"/api/incidents/{inc}", json={"status": "investigating", "expected_status": "closed"}).status_code
             for _ in range(29)]
    assert set(codes) == {409}
    r = _close(alice, inc, verdict="benign")
    assert r.status_code == 429
    assert r.headers.get("Retry-After")
    assert _get(alice, inc)["status"] == "open"


def test_an_invalid_body_does_not_count_toward_the_limit(make_case, alice):
    inc = make_case("alice")
    for _ in range(35):
        assert _close(alice, inc, verdict="maybe").status_code == 422
    assert _close(alice, inc, verdict="benign").status_code == 200
