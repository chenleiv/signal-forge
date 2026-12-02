"""What a failed Take or Close sends back: the answers the alerts page reads
(features/alerts/alerts.ts, and alerts.write-failures.spec.ts, which replays
these exact responses). Recorded against a real server with DEMO_MODE=false
on 2026-12-02 (docs/DECISIONS.md, "Failed Take and Close checked against a
real server"):
- 404: the alert is gone (evicted, or never existed), JSON `detail`.
- 429: WRITE_LIMIT, slowapi's JSON `error` and a Retry-After in seconds.
- 500: an unhandled error in the route, Starlette's plain-text answer, with
  no detail of the error.
"""
from __future__ import annotations

from collections import deque

import pytest
from fastapi.testclient import TestClient

import main
import store
from tests.conftest import session_client

TAKE = {"status": "acknowledged"}
CLOSE = {"status": "dismissed", "verdict": "benign", "summary": "Scanner noise"}


@pytest.fixture
def alerts(monkeypatch):
    q: deque = deque()
    monkeypatch.setattr(store, "alerts_store", q)
    from routers import alerts as alerts_router
    monkeypatch.setattr(alerts_router, "alerts_store", q)
    return q


def _alert() -> dict:
    return store._create_alert("test", "SQLi", "high", "9.9.9.9", "write failures")


@pytest.mark.parametrize("action", [TAKE, CLOSE])
def test_a_gone_alert_is_a_404_with_a_detail(alerts, action):
    r = session_client("admin", "admin").patch("/api/alerts/ALT-9999", json=action)
    assert r.status_code == 404
    assert r.headers["content-type"].startswith("application/json")
    assert r.json() == {"detail": "Alert not found"}


@pytest.mark.parametrize("action", [TAKE, CLOSE])
def test_an_evicted_alert_is_a_404(alerts, action):
    a = _alert()
    alerts.remove(a)   # what eviction does
    r = session_client("admin", "admin").patch(f"/api/alerts/{a['id']}", json=action)
    assert r.status_code == 404
    assert r.json() == {"detail": "Alert not found"}


@pytest.mark.parametrize("action", [TAKE, CLOSE])
def test_the_write_limit_is_a_429_with_retry_after_and_changes_nothing(alerts, action):
    a = _alert()
    client = session_client("admin", "admin")
    # A stale expected_owner: 409 and no change, but each one counts.
    for _ in range(30):
        assert client.patch(f"/api/alerts/{a['id']}", json={**TAKE, "expected_owner": "someone"}).status_code == 409
    r = client.patch(f"/api/alerts/{a['id']}", json=action)
    assert r.status_code == 429
    assert r.headers["content-type"].startswith("application/json")
    assert r.json() == {"error": "Rate limit exceeded: 30 per 1 minute"}
    assert r.headers["retry-after"].isdigit()
    assert 1 <= int(r.headers["retry-after"]) <= 60
    assert a["status"] == "new"
    assert a.get("owner") is None


@pytest.mark.parametrize("action", [TAKE, CLOSE])
def test_an_error_in_the_route_is_a_plain_500_that_reveals_nothing(alerts, monkeypatch, action):
    a = _alert()
    from routers import alerts as alerts_router

    def broken(*args, **kwargs):
        raise RuntimeError("secret internal detail")

    monkeypatch.setattr(alerts_router, "check_alert_patch", broken)
    client = TestClient(main.app, raise_server_exceptions=False)
    client.cookies.update(session_client("admin", "admin").cookies)
    r = client.patch(f"/api/alerts/{a['id']}", json=action)
    assert r.status_code == 500
    assert r.headers["content-type"].startswith("text/plain")
    assert r.text == "Internal Server Error"
    assert "secret" not in r.text
    assert a["status"] == "new"
