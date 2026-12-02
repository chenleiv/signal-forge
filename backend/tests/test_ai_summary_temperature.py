"""The AI summary asks Groq for a low temperature (routers/ip.py
GROQ_TEMPERATURE), so a summary run again reads much the same. The other
request settings are unchanged."""
from __future__ import annotations

from types import SimpleNamespace

import groq
import pytest

from routers import ip as ip_router
from tests.conftest import session_client

IP = "8.8.4.4"


class FakeGroq:
    requests: list[dict] = []

    def __init__(self, **_):
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    async def _create(self, **kwargs):
        FakeGroq.requests.append(kwargs)
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="A summary."))])


@pytest.fixture
def fake_groq(monkeypatch):
    FakeGroq.requests = []
    monkeypatch.setattr(groq, "AsyncGroq", FakeGroq)
    monkeypatch.setattr(ip_router, "GROQ_API_KEY", "test-key")
    monkeypatch.setattr(ip_router, "_ai_summary_cache", {})
    return FakeGroq


def test_the_request_uses_a_low_temperature(fake_groq):
    r = session_client("alice", "analyst").get(f"/api/ip/{IP}/ai-summary")
    assert r.json() == {"summary": "A summary."}
    [request] = fake_groq.requests
    assert request["temperature"] == 0.2
    assert ip_router.GROQ_TEMPERATURE == 0.2
    assert request["reasoning_effort"] == "low"
    assert request["max_tokens"] == 500
    assert request["model"] == ip_router.GROQ_MODEL
