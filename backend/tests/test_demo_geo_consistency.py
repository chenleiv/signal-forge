"""A simulated address names one place everywhere (docs/DECISIONS.md).

Its events carry the region of its simulated country, its alerts carry that
country, and /api/ip/{ip}/geo returns the same one, so a region rule such as
"High Score Russia" (score > 75 AND region = RU) fires only on addresses placed
in Russia. Addresses outside the pool keep their old behaviour.

Also: /history reports every stored event, and the AI summary context sends
MITRE technique names with the IDs.
"""
from __future__ import annotations

import json
from collections import defaultdict, deque
from datetime import datetime, timezone
from types import SimpleNamespace

import groq
import pytest

import main
import simulation as m
import store
from constants import COUNTRY_NAMES, GEO_DATA, MITRE_MAP, MITRE_NAMES, REGIONS
from routers import ip as ip_router
from simulated_pool import SIMULATED_GEO, SIMULATED_IPS, simulated_region
from tests.conftest import session_client

POOL_IP = next(iter(SIMULATED_IPS))
EU_COUNTRIES = {"DE", "NL", "RO", "UA"}


@pytest.fixture(autouse=True)
def _isolated_state(monkeypatch):
    monkeypatch.setattr(store, "ip_store", defaultdict(lambda: deque(maxlen=200)))
    monkeypatch.setattr(store, "alerts_store", deque(maxlen=100))
    monkeypatch.setattr(store, "incidents_store", deque(maxlen=50))
    monkeypatch.setattr(store, "_rules", [])
    monkeypatch.setattr(ip_router, "ip_store", store.ip_store)
    monkeypatch.setattr(m, "THREAT_IPS", {})
    monkeypatch.setattr(m, "FEED_STATUS", {"state": "unavailable", "reason": None})
    monkeypatch.setattr(ip_router, "_ai_summary_cache", {})


@pytest.fixture(params=[True, False], ids=["demo", "no-demo"])
def mode(request, monkeypatch):
    monkeypatch.setattr(store, "DEMO_MODE", request.param)
    monkeypatch.setattr(main, "DEMO_MODE", request.param)
    return request.param


@pytest.fixture
def demo(monkeypatch):
    monkeypatch.setattr(store, "DEMO_MODE", True)
    monkeypatch.setattr(main, "DEMO_MODE", True)


def _event(ip: str, attack_type: str = "SQLi") -> dict:
    return {
        "ip": ip, "score": 70, "threat_level": "high", "attack_type": attack_type,
        "region": simulated_region(ip), "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# ── The pool ──────────────────────────────────────────────────

def test_every_pool_address_has_a_known_country_and_an_event_region():
    for ip, geo in SIMULATED_GEO.items():
        code = geo["country_code"]
        assert code in COUNTRY_NAMES and geo["country"] == COUNTRY_NAMES[code], ip
        region = simulated_region(ip)
        assert region in REGIONS, ip
        assert region == ("EU" if code in EU_COUNTRIES else code), ip


def test_the_pool_still_spreads_over_several_regions():
    assert len({simulated_region(ip) for ip in SIMULATED_IPS}) >= 4
    assert any(simulated_region(ip) == "RU" for ip in SIMULATED_IPS)


# ── Events, alerts and /geo agree ─────────────────────────────

def test_stream_events_carry_the_region_of_their_address():
    m.use_simulated_feed()
    for _ in range(500):
        event = m.generate_threat()
        assert event["region"] == simulated_region(event["ip"]), event["ip"]


def test_a_pool_alert_names_the_country_geo_returns(mode):
    for ip in SIMULATED_IPS:
        alert = store._create_alert("behavioral", "RepeatedIP", "high", ip, "test alert")
        assert alert["country"] == SIMULATED_GEO[ip]["country"], ip
        assert alert["country_code"] == SIMULATED_GEO[ip]["country_code"], ip
        assert alert["risk_factors"]["geo"]["value"] == store.GEO_RISK_SCORES.get(alert["country_code"], 30)


def test_two_alerts_for_one_address_name_the_same_country():
    first = store._create_alert("behavioral", "RepeatedIP", "high", POOL_IP, "one")
    second = store._create_alert("behavioral", "Escalation", "critical", POOL_IP, "two")
    assert first["country"] == second["country"]


def test_geo_route_returns_the_alert_country(demo):
    alert = store._create_alert("behavioral", "RepeatedIP", "high", POOL_IP, "test alert")
    geo = session_client("alice", "analyst").get(f"/api/ip/{POOL_IP}/geo").json()
    assert geo["country_code"] == alert["country_code"]


def test_a_russia_region_rule_fires_only_on_addresses_placed_in_russia():
    store._rules.append({
        "id": "r1", "name": "High Score Russia", "enabled": True, "logic": "AND",
        "conditions": [
            {"field": "score", "operator": ">", "value": 75},
            {"field": "region", "operator": "=", "value": "RU"},
        ],
        "actions": ["alert"], "match_count": 0,
    })
    m.use_simulated_feed()
    for _ in range(3000):
        store._evaluate_rules(m.generate_threat())
    fired = [a for a in store.alerts_store if a["type"] == "High Score Russia"]
    assert fired, "the rule should fire on the Russian addresses of the pool"
    assert {a["country"] for a in fired} == {"Russia"}


# ── Addresses outside the pool are unchanged ──────────────────

def test_a_known_real_address_keeps_its_listed_country(mode):
    ip = next(iter(GEO_DATA))
    alert = store._create_alert("behavioral", "RepeatedIP", "high", ip, "test alert")
    assert alert["country"] == GEO_DATA[ip]["country"]


def test_any_other_address_still_gets_a_listed_country(mode):
    alert = store._create_alert("behavioral", "RepeatedIP", "high", "8.8.4.200", "test alert")
    assert alert["country_code"] in COUNTRY_NAMES


def test_events_of_other_addresses_keep_a_random_region(monkeypatch):
    monkeypatch.setattr(m, "THREAT_IPS", {"8.8.4.200": 50})
    regions = {m.generate_threat()["region"] for _ in range(300)}
    assert regions <= set(REGIONS) and len(regions) > 1


# ── /history counts every stored event ────────────────────────

def test_history_reports_every_stored_event(demo):
    for _ in range(120):
        store.ip_store[POOL_IP].append(_event(POOL_IP))
    body = session_client("alice", "analyst").get(f"/api/ip/{POOL_IP}/history").json()
    assert len(body["events"]) == 50
    assert body["total_events"] == 120
    assert body["regions"] == [simulated_region(POOL_IP)]


# ── AI summary context ────────────────────────────────────────

class _FakeGroq:
    prompts: list[str] = []

    def __init__(self, **_):
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    async def _create(self, **kwargs):
        _FakeGroq.prompts.append(kwargs["messages"][0]["content"])
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="A summary."))])


def test_ai_context_names_each_technique(demo, monkeypatch):
    _FakeGroq.prompts = []
    monkeypatch.setattr(groq, "AsyncGroq", _FakeGroq)
    monkeypatch.setattr(ip_router, "GROQ_API_KEY", "test-key")
    for attack_type in ("DDoS", "SQLi"):
        store.ip_store[POOL_IP].append(_event(POOL_IP, attack_type))

    r = session_client("alice", "analyst").get(f"/api/ip/{POOL_IP}/ai-summary")
    assert r.status_code == 200 and r.json() == {"summary": "A summary."}

    (prompt,) = _FakeGroq.prompts
    context = json.loads(prompt[prompt.index("{"):prompt.rindex("}") + 1])
    expected_ids = sorted(set(MITRE_MAP["DDoS"]) | set(MITRE_MAP["SQLi"]))
    assert context["mitre_techniques"] == [{"id": t, "name": MITRE_NAMES[t]} for t in expected_ids]
    assert {"id": "T1499", "name": "Endpoint Denial of Service"} in context["mitre_techniques"]
    assert "mitre_tags" not in context
    assert "only with the names given" in prompt
    assert "Do not quote exact event counts" in prompt


def test_every_mapped_technique_has_a_name():
    assert {t for tags in MITRE_MAP.values() for t in tags} <= set(MITRE_NAMES)
