"""Per-IP limits count per route, not per URL: changing the id in the path
does not reset a limit, and unknown paths never create a counter
(docs/DECISIONS.md, "Rate limits count per route, not per URL")."""
from __future__ import annotations

from collections import Counter, deque

import pytest
from fastapi.routing import APIRoute

import main
import store
from rate_limit import limiter
from tests.conftest import session_client

TAKE_STALE = {"status": "acknowledged", "expected_owner": "someone"}


@pytest.fixture
def alerts(monkeypatch):
    q: deque = deque()
    monkeypatch.setattr(store, "alerts_store", q)
    from routers import alerts as alerts_router
    monkeypatch.setattr(alerts_router, "alerts_store", q)
    return q


def _alert() -> dict:
    return store._create_alert("test", "SQLi", "high", "9.9.9.9", "route key")


def _stored_keys() -> int:
    return len(limiter.limiter.storage.storage)


def test_writes_spread_over_many_alerts_share_one_limit(alerts):
    client = session_client("admin", "admin")
    ids = [_alert()["id"] for _ in range(31)]
    # A stale expected_owner: 409 and no change, but each one counts.
    for alert_id in ids[:30]:
        assert client.patch(f"/api/alerts/{alert_id}", json=TAKE_STALE).status_code == 409
    r = client.patch(f"/api/alerts/{ids[30]}", json={"status": "acknowledged"})
    assert r.status_code == 429
    assert r.json() == {"error": "Rate limit exceeded: 30 per 1 minute"}


def test_lookups_spread_over_many_addresses_share_one_limit():
    client = session_client("admin", "admin")
    addresses = [f"8.8.{i}.1" for i in range(31)]
    for ip in addresses[:30]:
        assert client.get(f"/api/ip/{ip}/related").status_code == 200
    assert client.get(f"/api/ip/{addresses[30]}/related").status_code == 429


def test_a_full_route_leaves_other_routes_and_other_clients_alone(alerts):
    client = session_client("admin", "admin")
    a = _alert()
    for _ in range(30):
        client.patch(f"/api/alerts/{a['id']}", json=TAKE_STALE)
    assert client.patch(f"/api/alerts/{a['id']}", json=TAKE_STALE).status_code == 429
    # Another route of the same client still has its own budget.
    assert client.get("/api/alerts").status_code == 200
    assert client.get("/api/alerts/summary").status_code == 200
    # Another client address still has its own budget on the full route.
    other = session_client("admin", "admin")
    other.headers["X-Forwarded-For"] = "203.0.113.77"
    assert other.patch(f"/api/alerts/{a['id']}", json=TAKE_STALE).status_code == 409


def test_unknown_paths_and_many_ids_keep_the_counter_count_fixed(alerts):
    client = session_client("admin", "admin")
    before = _stored_keys()
    for i in range(50):
        client.get(f"/api/no-such-route/{i}")
        client.patch(f"/api/alerts/x/{i}/y", json={"status": "acknowledged"})
    assert _stored_keys() == before
    for i in range(20):
        client.patch(f"/api/alerts/ALT-{i}", json={"status": "acknowledged"})
    # One counter for the route, however many ids were used.
    assert _stored_keys() == before + 1


def _api_routes(routes):
    """Every APIRoute, including those of included routers (newer FastAPI
    keeps an included router as one wrapper entry in app.routes)."""
    for route in routes:
        if isinstance(route, APIRoute):
            yield route
            continue
        inner = getattr(route, "original_router", route)
        yield from _api_routes(getattr(inner, "routes", []))


def test_every_limited_route_function_is_one_route():
    """The bucket is the route function's "module.name": two routes sharing
    one function would share a budget. GET and HEAD of one route count once."""
    limited = set(limiter._route_limits)
    seen: Counter[str] = Counter()
    for route in _api_routes(main.app.routes):
        name = f"{route.endpoint.__module__}.{route.endpoint.__name__}"
        if name in limited:
            seen[name] += 1
    assert seen, "no limited routes found"
    assert {name: n for name, n in seen.items() if n > 1} == {}
    assert set(seen) == limited
