"""`ip =` in a detection rule needs one IP address (schemas.RuleCondition).

The evaluator compares `=` as an exact string match (store._eval_condition),
so a range or a partial address can never match. The stored rule "Malware
Indicator" (ip = 192.168.0.0/16) never fired for that reason. New and edited
rules are refused with 422; rules already stored are left as they are
(startup never changes stored data) and can still be disabled or deleted.
The client mirror is permissions.ruleConditionProblem.
"""
from __future__ import annotations

import pytest

import store
from schemas import IP_EQUALS_MESSAGE
from tests.conftest import login, session_client

MALWARE_INDICATOR = {"field": "ip", "operator": "=", "value": "192.168.0.0/16"}


@pytest.fixture
def admin():
    return session_client("admin", "admin")


@pytest.fixture
def keep_rules():
    rules = list(store._rules)
    yield
    store._rules[:] = rules


def _rule(*conditions: dict) -> dict:
    return {"name": "ip check", "conditions": list(conditions), "actions": ["alert"]}


def _message(response) -> str:
    return response.json()["detail"][0]["msg"]


@pytest.mark.parametrize("value", [
    "192.168.0.0/16", "192.168.", "192.168.1", "10.0.0.256", "01.2.3.4", " 203.0.113.7",
    "203.0.113.7 ", "", "evil.example", "2001:db8::/32", "[2001:db8::1]", 3232235520, 1.5,
])
def test_a_range_or_part_of_an_address_is_refused(admin, keep_rules, value):
    before = [dict(r) for r in store._rules]
    r = admin.post("/api/rules", json=_rule({"field": "ip", "operator": "=", "value": value}))
    assert r.status_code == 422
    assert IP_EQUALS_MESSAGE in _message(r)
    assert [dict(r) for r in store._rules] == before


@pytest.mark.parametrize("value", ["203.0.113.7", "0.0.0.0", "2001:db8::1", "::ffff:192.0.2.1"])
def test_one_address_is_accepted(admin, keep_rules, value):
    r = admin.post("/api/rules", json=_rule({"field": "ip", "operator": "=", "value": value}))
    assert r.status_code == 200, r.text
    assert r.json()["conditions"] == [{"field": "ip", "operator": "=", "value": value}]


def test_contains_still_takes_part_of_an_address(admin, keep_rules):
    r = admin.post("/api/rules", json=_rule({"field": "ip", "operator": "contains", "value": "192.168."}))
    assert r.status_code == 200, r.text


def test_other_fields_with_equals_are_unchanged(admin, keep_rules):
    r = admin.post("/api/rules", json=_rule({"field": "region", "operator": "=", "value": "RU"},
                                            {"field": "score", "operator": "=", "value": 90}))
    assert r.status_code == 200, r.text


def test_an_edit_to_a_range_is_refused_and_changes_nothing(admin, keep_rules):
    rule = admin.post("/api/rules", json=_rule({"field": "ip", "operator": "=", "value": "203.0.113.7"})).json()
    r = admin.patch(f"/api/rules/{rule['id']}", json={"conditions": [MALWARE_INDICATOR]})
    assert r.status_code == 422
    assert IP_EQUALS_MESSAGE in _message(r)
    stored = next(x for x in store._rules if x["id"] == rule["id"])
    assert stored["conditions"] == [{"field": "ip", "operator": "=", "value": "203.0.113.7"}]


def test_an_analyst_gets_403_before_the_body_is_judged(keep_rules):
    r = login().post("/api/rules", json=_rule(MALWARE_INDICATOR))
    assert r.status_code == 403


def test_a_stored_range_rule_can_still_be_disabled_and_deleted(admin, keep_rules):
    """The rule already in a database: loaded as it is, never fires, and the
    owner can switch it off or remove it without first fixing it."""
    stored = {"id": "malware-indicator", "name": "Malware Indicator", "enabled": True, "logic": "AND",
              "conditions": [dict(MALWARE_INDICATOR)], "actions": ["alert"], "match_count": 0,
              "created_at": "2026-11-01T00:00:00+00:00"}
    store._rules.append(stored)
    assert not store._eval_condition(stored["conditions"][0], {"ip": "192.168.1.10"})
    assert admin.patch("/api/rules/malware-indicator", json={"enabled": False}).status_code == 200
    assert stored["enabled"] is False
    assert admin.delete("/api/rules/malware-indicator").status_code in (200, 204)
    assert all(r["id"] != "malware-indicator" for r in store._rules)
