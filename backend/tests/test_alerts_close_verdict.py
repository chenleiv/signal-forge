"""Close an alert with a verdict and a short summary (PATCH /api/alerts/{id}
with status "dismissed"). The verdict is one of true_positive,
false_positive or benign; the summary is trimmed, at most 280 characters,
with no control characters. Both are allowed only with status dismissed
(422 otherwise) and both stay optional for API clients. Who may close is
unchanged: an analyst a new alert or their own, a manager or an admin any
alert; a closed alert is closed for everyone (409); demo mode refuses every
write (403)."""
from __future__ import annotations

from collections import deque
from datetime import datetime

import pytest

import main
import store
from tests.conftest import session_client

CLIENTS = {
    "alice": ("alice", "analyst"),
    "bob": ("bob", "analyst"),
    "mira": ("mira", "manager"),
    "admin": ("admin", "admin"),
}

VERDICTS = ["true_positive", "false_positive", "benign"]


@pytest.fixture
def alerts(monkeypatch):
    q: deque = deque()
    monkeypatch.setattr(store, "alerts_store", q)
    from routers import alerts as alerts_router
    monkeypatch.setattr(alerts_router, "alerts_store", q)
    return q


def _alert(owner: str | None = None, status: str | None = None) -> dict:
    a = store._create_alert("test", "SQLi", "high", "9.9.9.9", "close")
    if owner is not None:
        a.update(status="acknowledged", owner=owner,
                 taken_at="2026-11-30T10:00:00+00:00", acknowledged_at="2026-11-30T10:00:00+00:00")
    if status is not None:
        a["status"] = status
    return a


def _patch(name: str, alert: dict, body: dict):
    return session_client(*CLIENTS[name]).patch(f"/api/alerts/{alert['id']}", json=body)


def _close(verdict: str | None = "true_positive", summary: str | None = None) -> dict:
    body: dict = {"status": "dismissed"}
    if verdict is not None:
        body["verdict"] = verdict
    if summary is not None:
        body["summary"] = summary
    return body


# ── New alerts start without close fields ─────────────────────

def test_a_new_alert_has_empty_close_fields(alerts):
    a = _alert()
    assert (a["verdict"], a["summary"], a["closed_by"], a["closed_at"]) == (None, None, None, None)


# ── Valid closes ──────────────────────────────────────────────

@pytest.mark.parametrize("verdict", VERDICTS)
def test_each_verdict_is_stored_with_who_closed_and_when(alerts, verdict):
    a = _alert()
    r = _patch("alice", a, _close(verdict, "Checked the logs"))
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "dismissed"
    assert body["verdict"] == verdict
    assert body["summary"] == "Checked the logs"
    assert body["closed_by"] == "alice"
    assert datetime.fromisoformat(body["closed_at"]).tzinfo is not None
    assert store._find_alert(a["id"])["verdict"] == verdict


def test_closing_without_a_verdict_still_works_for_api_clients(alerts):
    a = _alert()
    r = _patch("alice", a, {"status": "dismissed"})
    assert r.status_code == 200
    body = r.json()
    assert (body["verdict"], body["summary"], body["closed_by"]) == (None, None, "alice")
    assert body["closed_at"]


def test_explicit_null_verdict_and_summary_mean_none(alerts):
    a = _alert()
    r = _patch("alice", a, {"status": "dismissed", "verdict": None, "summary": None})
    assert r.status_code == 200
    assert (r.json()["verdict"], r.json()["summary"]) == (None, None)


def test_summary_is_trimmed(alerts):
    a = _alert()
    r = _patch("alice", a, _close(summary="   benign scanner   "))
    assert r.json()["summary"] == "benign scanner"


def test_a_blank_summary_is_stored_as_none(alerts):
    a = _alert()
    r = _patch("alice", a, _close(summary="    "))
    assert r.status_code == 200
    assert r.json()["summary"] is None


def test_summary_of_exactly_280_characters_is_accepted(alerts):
    a = _alert()
    text = "x" * 280
    r = _patch("alice", a, _close(summary=f"  {text}  "))   # the limit counts after trimming
    assert r.status_code == 200
    assert r.json()["summary"] == text


def test_summary_counts_code_points_not_utf16_units(alerts):
    a = _alert()
    text = "\U0001F600" * 280                                  # 280 emoji, 560 UTF-16 units
    r = _patch("alice", a, _close(summary=text))
    assert r.status_code == 200
    assert r.json()["summary"] == text


# ── Invalid bodies: 422, nothing changes ──────────────────────

def _assert_422_unchanged(a: dict, body: dict, name: str = "alice"):
    before = dict(a)
    r = _patch(name, a, body)
    assert r.status_code == 422, r.text
    assert store._find_alert(a["id"]) == before
    return r


@pytest.mark.parametrize("verdict", ["malicious", "TRUE_POSITIVE", "", 1, True, ["benign"]])
def test_an_unknown_verdict_is_refused(alerts, verdict):
    _assert_422_unchanged(_alert(), {"status": "dismissed", "verdict": verdict})


def test_summary_of_281_characters_is_refused(alerts):
    r = _assert_422_unchanged(_alert(), _close(summary="x" * 281))
    assert "280" in r.text


def test_an_oversized_raw_summary_is_refused(alerts):
    _assert_422_unchanged(_alert(), _close(summary=" " * 1001))


@pytest.mark.parametrize("summary", [123, True, ["text"], {"text": "x"}])
def test_a_non_string_summary_is_refused(alerts, summary):
    _assert_422_unchanged(_alert(), {"status": "dismissed", "verdict": "benign", "summary": summary})


@pytest.mark.parametrize("char", ["\x00", "\x07", "\n", "\t", "\r", "\x1b", "\x7f", "\x85", "‮", "⁦"])
def test_control_and_bidi_characters_are_refused(alerts, char):
    r = _assert_422_unchanged(_alert(), _close(summary=f"before{char}after"))
    assert "control characters" in r.text


@pytest.mark.parametrize("body", [
    {"status": "acknowledged", "verdict": "benign"},
    {"status": "acknowledged", "summary": "taking it"},
    {"status": "acknowledged", "verdict": "benign", "summary": "x"},
])
def test_verdict_or_summary_without_dismissed_is_refused(alerts, body):
    r = _assert_422_unchanged(_alert(), body)
    assert "only with status dismissed" in r.text


def test_an_unknown_field_is_refused(alerts):
    _assert_422_unchanged(_alert(), {"status": "dismissed", "closed_by": "mallory"})


# ── Who may close ─────────────────────────────────────────────

@pytest.mark.parametrize("name", ["alice", "mira", "admin"])
def test_anyone_closes_a_new_alert(alerts, name):
    a = _alert()
    r = _patch(name, a, _close("benign", "Scanner"))
    assert r.status_code == 200
    assert r.json()["closed_by"] == name


def test_an_analyst_closes_their_own_alert(alerts):
    a = _alert(owner="alice")
    r = _patch("alice", a, _close("false_positive", "Known host"))
    assert r.status_code == 200
    assert (a["status"], a["owner"], a["closed_by"]) == ("dismissed", "alice", "alice")


def test_an_analyst_cannot_close_someone_elses_alert(alerts):
    a = _alert(owner="bob")
    before = dict(a)
    r = _patch("alice", a, _close("benign", "Not mine"))
    assert r.status_code == 403
    assert r.json()["detail"] == "Only the alert's owner, a manager or an admin can change this alert"
    assert store._find_alert(a["id"]) == before


@pytest.mark.parametrize("lead", ["mira", "admin"])
def test_manager_and_admin_close_someone_elses_alert(alerts, lead):
    a = _alert(owner="alice")
    r = _patch(lead, a, _close("true_positive", "Escalated"))
    assert r.status_code == 200
    assert (a["owner"], a["closed_by"], a["verdict"]) == ("alice", lead, "true_positive")


@pytest.mark.parametrize("name", ["alice", "bob", "mira", "admin"])
def test_a_closed_alert_stays_closed_for_everyone(alerts, name):
    a = _alert(owner="alice")
    assert _patch("alice", a, _close("benign", "First close")).status_code == 200
    before = dict(a)
    r = _patch(name, a, _close("true_positive", "Second close"))
    assert r.status_code == 409
    assert r.json()["detail"] == "This alert is closed"
    assert store._find_alert(a["id"]) == before


def test_closing_an_unknown_alert_is_404(alerts):
    r = session_client(*CLIENTS["alice"]).patch("/api/alerts/ALT-NOPE", json=_close())
    assert r.status_code == 404


def test_closed_alerts_are_listed_only_with_include_dismissed(alerts):
    a = _alert()
    assert _patch("alice", a, _close("benign", "Scanner")).status_code == 200
    client = session_client(*CLIENTS["alice"])
    assert [x["id"] for x in client.get("/api/alerts").json()] == []
    listed = client.get("/api/alerts", params={"include_dismissed": "true"}).json()
    assert [(x["id"], x["verdict"], x["summary"], x["closed_by"]) for x in listed] == [
        (a["id"], "benign", "Scanner", "alice"),
    ]


# ── Demo mode is read-only ────────────────────────────────────

@pytest.mark.parametrize("body", [
    _close("benign", "Scanner"),
    {"status": "dismissed", "verdict": "nonsense"},          # refused before validation
    {"status": "acknowledged", "verdict": "benign"},
])
def test_demo_mode_refuses_every_close(alerts, monkeypatch, body):
    monkeypatch.setattr(main, "DEMO_MODE", True)
    a = _alert()
    before = dict(a)
    r = _patch("alice", a, body)
    assert r.status_code == 403
    assert r.json()["detail"] == "Read-only demo"
    assert store._find_alert(a["id"]) == before
