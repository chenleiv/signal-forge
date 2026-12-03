"""An unhandled error (500) carries the same security headers as every other
response, and its body reveals nothing about the error
(docs/DECISIONS.md, "Unhandled 500s carry the security headers")."""
from __future__ import annotations

from collections import deque

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.responses import StreamingResponse

import main
import store
from security_headers import API_CSP, COMMON_HEADERS, HSTS, SPA_CSP, SecurityHeadersMiddleware
from tests.conftest import session_client

SECRET = "secret internal detail"


def _assert_common(r):
    for name, value in COMMON_HEADERS.items():
        assert r.headers.get(name) == value, name


def _assert_reveals_nothing(r):
    assert r.status_code == 500
    assert r.headers["content-type"].startswith("text/plain")
    assert r.text == "Internal Server Error"
    assert "secret" not in r.text
    assert "RuntimeError" not in r.text
    assert "Traceback" not in r.text


@pytest.fixture
def broken_alert(monkeypatch):
    q: deque = deque()
    monkeypatch.setattr(store, "alerts_store", q)
    from routers import alerts as alerts_router
    monkeypatch.setattr(alerts_router, "alerts_store", q)

    def broken(*args, **kwargs):
        raise RuntimeError(SECRET)

    monkeypatch.setattr(alerts_router, "check_alert_patch", broken)
    return store._create_alert("test", "SQLi", "high", "9.9.9.9", "unhandled error")


def _client(**kwargs) -> TestClient:
    client = TestClient(main.app, raise_server_exceptions=False, **kwargs)
    client.cookies.update(session_client("admin", "admin").cookies)
    return client


def test_an_unhandled_error_on_the_real_app_has_the_api_headers(broken_alert):
    r = _client().patch(f"/api/alerts/{broken_alert['id']}", json={"status": "acknowledged"})
    _assert_reveals_nothing(r)
    _assert_common(r)
    assert r.headers["Content-Security-Policy"] == API_CSP
    assert r.headers["Cache-Control"] == "no-store"
    assert "Strict-Transport-Security" not in r.headers
    assert broken_alert["status"] == "new"


def test_an_unhandled_error_over_https_has_hsts(broken_alert):
    client = _client(base_url="https://testserver")
    r = client.patch(f"/api/alerts/{broken_alert['id']}", json={"status": "acknowledged"})
    _assert_reveals_nothing(r)
    assert r.headers["Strict-Transport-Security"] == HSTS


def test_the_error_is_still_raised_for_logging(broken_alert):
    """The 500 is sent, then the exception goes on to Starlette and uvicorn,
    which log it."""
    client = TestClient(main.app, raise_server_exceptions=True)
    client.cookies.update(session_client("admin", "admin").cookies)
    with pytest.raises(RuntimeError, match=SECRET):
        client.patch(f"/api/alerts/{broken_alert['id']}", json={"status": "acknowledged"})


def _small_app() -> FastAPI:
    app = FastAPI()

    @app.get("/api/boom")
    async def api_boom():
        raise RuntimeError(SECRET)

    @app.get("/page")
    async def page_boom():
        raise RuntimeError(SECRET)

    @app.get("/api/late")
    async def late_boom():
        async def body():
            yield b"partial"
            raise RuntimeError(SECRET)
        return StreamingResponse(body(), media_type="text/plain")

    app.add_middleware(SecurityHeadersMiddleware)
    return app


def test_an_unhandled_error_on_a_spa_path_has_the_spa_csp():
    r = TestClient(_small_app(), raise_server_exceptions=False).get("/page")
    _assert_reveals_nothing(r)
    _assert_common(r)
    assert r.headers["Content-Security-Policy"] == SPA_CSP
    assert "Cache-Control" not in r.headers


def test_an_unhandled_error_on_a_small_app_api_path_has_the_api_headers():
    r = TestClient(_small_app(), raise_server_exceptions=False).get("/api/boom")
    _assert_reveals_nothing(r)
    _assert_common(r)
    assert r.headers["Content-Security-Policy"] == API_CSP


def test_an_error_after_the_response_started_sends_no_second_response():
    """Headers were already sent with the 200; nothing more is sent, and the
    error is still raised."""
    client = TestClient(_small_app(), raise_server_exceptions=True)
    with pytest.raises(RuntimeError, match=SECRET):
        client.get("/api/late")
