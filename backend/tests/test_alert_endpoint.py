"""Alerts carry a simulated endpoint context (host, user, process and command
line) and the MITRE tactic of their technique, for the EDR-style alert row.

The command line is untrusted text: control, format (bidi) and separator
characters are shown as a visible escape, and every string has a cap in
code points. Simulated hosts use no address outside 203.0.113.0/24 besides
internal 10.x subnets.
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict, deque

import pytest

import endpoint_context
import store
from constants import ASSET_HOSTS, ASSET_NAMES, ENDPOINT_CHAINS, MITRE_MAP, MITRE_NAMES, MITRE_TACTICS
from endpoint_context import COMMAND_LINE_MAX, build_endpoint, endpoint_text
from simulated_pool import SIMULATED_IPS

POOL_IP = next(iter(SIMULATED_IPS))
HOSTNAME = re.compile(r"^[A-Za-z0-9-]{1,63}$")
GUID = re.compile(r"^p-[0-9a-f]{16}$")
DOC_NET = ipaddress.ip_network("203.0.113.0/24")
INTERNAL_NET = ipaddress.ip_network("10.0.0.0/8")
ADDRESS = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b")


@pytest.fixture(autouse=True)
def _isolated_state(monkeypatch):
    monkeypatch.setattr(store, "ip_store", defaultdict(lambda: deque(maxlen=200)))
    alerts = deque()
    monkeypatch.setattr(store, "alerts_store", alerts)
    from routers import alerts as alerts_router
    monkeypatch.setattr(alerts_router, "alerts_store", alerts)


@pytest.fixture(params=[True, False], ids=["demo", "no-demo"])
def mode(request, monkeypatch):
    monkeypatch.setattr(store, "DEMO_MODE", request.param)
    return request.param


def _alerts(n: int) -> list[dict]:
    types = list(MITRE_MAP)
    return [store._create_alert("rule", types[i % len(types)], "high", POOL_IP, "endpoint") for i in range(n)]


# ── endpoint_text ────────────────────────────────────────────

def test_plain_text_is_unchanged():
    assert endpoint_text('cmd.exe /c "whoami"', 100) == ('cmd.exe /c "whoami"', False)


@pytest.mark.parametrize("raw, shown", [
    ("a‮b", "a\\u{202E}b"),     # right-to-left override (Cf)
    ("a⁦b", "a\\u{2066}b"),     # left-to-right isolate (Cf)
    ("a\x00b", "a\\u{0000}b"),       # NUL (Cc)
    ("a\nb\rc", "a\\u{000A}b\\u{000D}c"),
    ("a\tb", "a\\u{0009}b"),
    ("a\x1b[31mb", "a\\u{001B}[31mb"),  # terminal escape
    ("a b", "a\\u{2028}b"),     # line separator (Zl)
    ("a​b", "a\\u{200B}b"),     # zero width space (Cf)
])
def test_hidden_characters_become_a_visible_escape(raw, shown):
    assert endpoint_text(raw, 100) == (shown, False)


def test_html_is_kept_as_text_not_escaped_or_dropped():
    # The client renders text only; the server neither escapes nor strips.
    raw = '<img src=x onerror="alert(1)"><script>alert(2)</script>'
    assert endpoint_text(raw, 1024) == (raw, False)


def test_cut_at_the_cap_in_code_points():
    text, cut = endpoint_text("😀" * 10, 4)
    assert (text, cut) == ("😀" * 4, True)
    assert endpoint_text("x" * 5, 5) == ("x" * 5, False)


def test_an_escape_is_never_cut_in_half():
    text, cut = endpoint_text("abc‮def", 6)
    assert (text, cut) == ("abc", True)


def test_command_line_cap(monkeypatch):
    long_chain = {"T1059": {"windows": [("p.exe", "q.exe", "A" * 5000, None)]}}
    monkeypatch.setattr(endpoint_context, "ENDPOINT_CHAINS", long_chain)
    process = build_endpoint("ALT-9999", "T1059", "Dev Workstation")["process"]
    assert len(process["command_line"]) == COMMAND_LINE_MAX == 1024
    assert process["command_line_truncated"] is True


# ── build_endpoint and the alert fields ──────────────────────

def test_every_alert_has_the_new_fields(mode):
    for alert in _alerts(40):
        assert alert["mitre_tactic"] == MITRE_TACTICS[alert["mitre_technique"]][1]
        assert alert["mitre_tactic_id"] == MITRE_TACTICS[alert["mitre_technique"]][0]
        assert alert["mitre_technique_name"] == MITRE_NAMES[alert["mitre_technique"]]
        endpoint = alert["endpoint"]
        assert endpoint["simulated"] is True
        assert HOSTNAME.match(endpoint["hostname"])
        os_name, hosts = ASSET_HOSTS[alert["affected_asset"]]
        assert endpoint["os"] == os_name and endpoint["hostname"] in hosts


def test_process_shape_and_limits():
    for alert in _alerts(200):
        endpoint = alert["endpoint"]
        process = endpoint["process"]
        if process is None:
            assert endpoint["user"] is None
            continue
        assert set(process) == {
            "guid", "pid", "name", "command_line", "command_line_truncated", "parent_guid", "parent_name",
        }
        assert GUID.match(process["guid"]) and GUID.match(process["parent_guid"])
        assert process["guid"] != process["parent_guid"]
        assert isinstance(process["pid"], int) and 4 <= process["pid"] <= 65535
        if endpoint["os"] == "windows":
            assert process["pid"] % 4 == 0
        assert 0 < len(process["name"]) <= 64 and 0 < len(process["parent_name"]) <= 64
        assert 0 < len(endpoint["user"]) <= 104
        assert 0 < len(process["command_line"]) <= 1024
        assert process["command_line_truncated"] is False


@pytest.mark.parametrize("technique", ["T1498", "T1499"])
def test_network_floods_have_a_host_but_no_process(technique):
    endpoint = build_endpoint("ALT-0001", technique, "Web Server")
    assert endpoint["hostname"] in ASSET_HOSTS["Web Server"][1]
    assert endpoint["process"] is None and endpoint["user"] is None


def test_chains_cover_every_host_technique_on_both_systems():
    for technique in {t for ts in MITRE_MAP.values() for t in ts} - {"T1498", "T1499"}:
        assert set(ENDPOINT_CHAINS[technique]) == {"windows", "linux"}, technique
    assert set(ASSET_HOSTS) == set(ASSET_NAMES)


def test_only_documentation_or_internal_addresses():
    texts = [c[2] for chains in ENDPOINT_CHAINS.values() for os_chains in chains.values() for c in os_chains]
    texts += [a["endpoint"]["process"]["command_line"] for a in _alerts(300) if a["endpoint"]["process"]]
    found = {m for t in texts for m in ADDRESS.findall(t)}
    assert found, "the chains name at least one address"
    for address in found:
        net = ipaddress.ip_network(address, strict=False)
        assert net.subnet_of(DOC_NET) or net.subnet_of(INTERNAL_NET), address


def test_only_example_domains():
    texts = [c[2] for chains in ENDPOINT_CHAINS.values() for os_chains in chains.values() for c in os_chains]
    for host in re.findall(r"https?://([^/:\s]+)", " ".join(texts)):
        if not ADDRESS.fullmatch(host):
            assert host.endswith(".example"), host


def test_the_endpoint_is_deterministic_per_alert_id():
    assert build_endpoint("ALT-0042", "T1059", "Dev Workstation") == build_endpoint("ALT-0042", "T1059", "Dev Workstation")


def test_endpoint_does_not_change_the_other_draws(monkeypatch):
    # The endpoint has its own seed: the alert without it is what it was.
    monkeypatch.setattr(store, "_alert_counter", 0)
    with_endpoint = store._create_alert("rule", "SQLi", "high", POOL_IP, "same")
    monkeypatch.setattr(store, "_alert_counter", 0)
    monkeypatch.setattr(store, "build_endpoint", lambda *a: None)
    without = store._create_alert("rule", "SQLi", "high", POOL_IP, "same")
    for key in ("detection_source", "confidence_score", "affected_asset", "country", "mitre_technique"):
        assert with_endpoint[key] == without[key], key
    assert [e["description"] for e in with_endpoint["event_timeline"]] == [
        e["description"] for e in without["event_timeline"]
    ]


def test_alerts_route_returns_the_endpoint():
    from tests.conftest import session_client

    created = _alerts(1)[0]
    body = session_client("alice", "analyst").get("/api/alerts").json()
    returned = next(a for a in body if a["id"] == created["id"])
    assert returned["endpoint"] == created["endpoint"]
    assert returned["mitre_tactic"] == created["mitre_tactic"]
