"""Alerts carry a simulated process tree (endpoint.processes) around the
alerting process, for the EDR process tree view.

Every tree, simulated or not, passes validate_process_tree: at most 16 nodes,
depth at most 8, one root, no dangling parents, no cycles, the alerting
process present, and every string cleaned and capped as in stage 1. An
invalid tree is dropped whole (owner decision D3).
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict, deque

import pytest

import endpoint_context
import store
from constants import ENDPOINT_CHAINS, ENDPOINT_USERS, MITRE_MAP, PROCESS_TREES
from endpoint_context import (
    COMMAND_LINE_MAX,
    PROCESS_NAME_MAX,
    PROCESS_TREE_MAX_DEPTH,
    PROCESS_TREE_MAX_NODES,
    USER_MAX,
    build_endpoint,
    validate_process_tree,
)
from simulated_pool import SIMULATED_IPS

POOL_IP = next(iter(SIMULATED_IPS))
GUID = re.compile(r"^p-[0-9a-f]{16}$")
DOC_NET = ipaddress.ip_network("203.0.113.0/24")
INTERNAL_NET = ipaddress.ip_network("10.0.0.0/8")
ADDRESS = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b")
NODE_KEYS = {
    "guid", "pid", "name", "command_line", "command_line_truncated",
    "parent_guid", "parent_name", "user", "verdict",
}
SERVICE_USERS = {"NT AUTHORITY\\SYSTEM", "NT AUTHORITY\\NETWORK SERVICE", "IIS APPPOOL\\shop"}


@pytest.fixture(autouse=True)
def _isolated_state(monkeypatch):
    monkeypatch.setattr(store, "ip_store", defaultdict(lambda: deque(maxlen=200)))
    alerts = deque()
    monkeypatch.setattr(store, "alerts_store", alerts)
    from routers import alerts as alerts_router
    monkeypatch.setattr(alerts_router, "alerts_store", alerts)


def _alerts(n: int) -> list[dict]:
    types = list(MITRE_MAP)
    return [store._create_alert("rule", types[i % len(types)], "high", POOL_IP, "endpoint") for i in range(n)]


def _node(guid: str, parent: str | None, **extra) -> dict:
    node = {
        "guid": guid, "pid": 100, "name": f"{guid}.exe", "command_line": guid,
        "parent_guid": parent, "user": "root", "verdict": "normal",
    }
    node.update(extra)
    return node


def _chain(length: int) -> list[dict]:
    return [_node(f"n{i}", f"n{i - 1}" if i else None) for i in range(length)]


def _depths(nodes: list[dict]) -> dict[str, int]:
    depth: dict[str, int] = {}
    for node in nodes:  # pre-order: a parent always comes first
        depth[node["guid"]] = 0 if node["parent_guid"] is None else depth[node["parent_guid"]] + 1
    return depth


def _template_texts() -> list[str]:
    return [row[2] for trees in PROCESS_TREES.values() for _, rows in trees.values() for row in rows]


# ── The simulated trees ──────────────────────────────────────

def test_every_alert_with_a_process_has_a_tree():
    for alert in _alerts(200):
        endpoint = alert["endpoint"]
        if endpoint["process"] is None:
            assert endpoint["processes"] is None
        else:
            assert isinstance(endpoint["processes"], list), alert["mitre_technique"]


@pytest.mark.parametrize("technique", ["T1498", "T1499"])
def test_network_floods_have_no_tree(technique):
    assert build_endpoint("ALT-0001", technique, "Web Server")["processes"] is None


def test_tree_shape_and_limits():
    for alert in _alerts(300):
        endpoint = alert["endpoint"]
        nodes = endpoint["processes"]
        if nodes is None:
            continue
        assert 3 <= len(nodes) <= 9
        assert all(set(n) == NODE_KEYS for n in nodes)
        roots = [n for n in nodes if n["parent_guid"] is None]
        assert len(roots) == 1 and roots[0] is nodes[0]
        assert roots[0]["parent_name"] is None
        assert max(_depths(nodes).values()) <= PROCESS_TREE_MAX_DEPTH
        assert len({n["guid"] for n in nodes}) == len(nodes)
        assert len({n["pid"] for n in nodes}) == len(nodes), "pids are distinct"
        by_guid = {n["guid"]: n for n in nodes}
        for node in nodes:
            assert GUID.match(node["guid"])
            assert isinstance(node["pid"], int) and 0 < node["pid"] <= 65535
            if endpoint["os"] == "windows":
                assert node["pid"] % 4 == 0
            assert node["verdict"] in {"malicious", "suspicious", "normal"}
            assert 0 < len(node["name"]) <= PROCESS_NAME_MAX
            assert 0 < len(node["command_line"]) <= COMMAND_LINE_MAX
            assert 0 < len(node["user"]) <= USER_MAX
            if node["parent_guid"] is not None:
                assert node["parent_name"] == by_guid[node["parent_guid"]]["name"]


def test_the_alerting_node_is_the_stage_1_process():
    for alert in _alerts(200):
        endpoint = alert["endpoint"]
        if endpoint["processes"] is None:
            continue
        process = endpoint["process"]
        alerting = [n for n in endpoint["processes"] if n["guid"] == process["guid"]]
        assert len(alerting) == 1
        node = alerting[0]
        assert {k: node[k] for k in process} == process
        assert node["user"] == endpoint["user"]
        parent = next(n for n in endpoint["processes"] if n["guid"] == process["parent_guid"])
        assert parent["name"] == process["parent_name"]


def test_the_tree_does_not_change_the_stage_1_fields(monkeypatch):
    with_tree = [build_endpoint(f"ALT-{i:04d}", t, "Dev Workstation") for i, t in enumerate(PROCESS_TREES)]
    monkeypatch.setattr(endpoint_context, "PROCESS_TREES", {})
    without = [build_endpoint(f"ALT-{i:04d}", t, "Dev Workstation") for i, t in enumerate(PROCESS_TREES)]
    for a, b in zip(with_tree, without, strict=True):
        assert b["processes"] is None and a["processes"] is not None
        assert {k: v for k, v in a.items() if k != "processes"} == {k: v for k, v in b.items() if k != "processes"}


def test_the_tree_is_deterministic_per_alert_id():
    first = build_endpoint("ALT-0042", "T1059", "Dev Workstation")["processes"]
    assert first == build_endpoint("ALT-0042", "T1059", "Dev Workstation")["processes"]


def test_a_tree_that_does_not_fit_the_chain_is_left_out(monkeypatch):
    other_chain = {"T1059": {"windows": [("p.exe", "q.exe", "p.exe -x", None)]}}
    monkeypatch.setattr(endpoint_context, "ENDPOINT_CHAINS", other_chain)
    endpoint = build_endpoint("ALT-9999", "T1059", "Dev Workstation")
    assert endpoint["process"]["name"] == "p.exe"
    assert endpoint["processes"] is None


def test_a_tree_exists_for_every_chain():
    assert set(PROCESS_TREES) == set(ENDPOINT_CHAINS)
    for technique, chains in ENDPOINT_CHAINS.items():
        assert set(PROCESS_TREES[technique]) == set(chains), technique


def test_the_alerting_template_node_equals_the_chain_entry():
    for technique, chains in ENDPOINT_CHAINS.items():
        for os_name, entries in chains.items():
            alerting_index, rows = PROCESS_TREES[technique][os_name]
            parent_index, name, command_line, user, _ = rows[alerting_index]
            assert len(entries) == 1, "one chain per technique and OS"
            chain_name, chain_parent, chain_command_line, chain_user = entries[0]
            assert (name, command_line, user) == (chain_name, chain_command_line, chain_user), (technique, os_name)
            assert parent_index is not None and rows[parent_index][1] == chain_parent, (technique, os_name)


def test_templates_are_valid_trees():
    for technique, trees in PROCESS_TREES.items():
        for os_name, (alerting_index, rows) in trees.items():
            assert 3 <= len(rows) <= 9, (technique, os_name)
            assert 0 <= alerting_index < len(rows)
            assert [r[0] for r in rows].count(None) == 1
            for index, (parent, _, _, user, verdict) in enumerate(rows):
                assert parent is None or 0 <= parent < index, "a parent is listed before its children"
                assert verdict in {"malicious", "suspicious", "normal"}
                assert user is None or user in SERVICE_USERS or user in ENDPOINT_USERS[os_name], user


def test_tree_templates_name_only_documentation_or_internal_addresses():
    found = {m for t in _template_texts() for m in ADDRESS.findall(t)}
    assert found, "the trees name at least one address"
    for address in found:
        net = ipaddress.ip_network(address, strict=False)
        assert net.subnet_of(DOC_NET) or net.subnet_of(INTERNAL_NET), address


def test_tree_templates_name_only_example_domains():
    hosts = re.findall(r"(?:https?|stratum\+tcp)://([^/:\s\"]+)", " ".join(_template_texts()))
    assert hosts
    for host in hosts:
        if not ADDRESS.fullmatch(host):
            assert host.endswith(".example"), host


def test_alerts_route_returns_the_tree():
    from tests.conftest import session_client

    created = next(a for a in _alerts(20) if a["endpoint"]["processes"])
    body = session_client("alice", "analyst").get("/api/alerts").json()
    returned = next(a for a in body if a["id"] == created["id"])
    assert returned["endpoint"]["processes"] == created["endpoint"]["processes"]


# ── validate_process_tree: accepted input ────────────────────

def test_a_valid_tree_comes_back_in_pre_order_with_siblings_in_input_order():
    nodes = [
        _node("c2", "root"),
        _node("root", None),
        _node("g1", "c1"),
        _node("c1", "root"),
        _node("c3", "root"),
    ]
    tree = validate_process_tree(nodes, "g1")
    assert [n["guid"] for n in tree] == ["root", "c2", "c1", "g1", "c3"]
    assert validate_process_tree(nodes, "g1") == tree, "stable across calls"


def test_parent_name_comes_from_the_parent_node_not_the_input():
    nodes = [_node("root", None, parent_name="spoofed"), _node("a", "root", parent_name="lsass.exe")]
    tree = validate_process_tree(nodes, "a")
    assert tree[0]["parent_name"] is None
    assert tree[1]["parent_name"] == "root.exe"


def test_extra_keys_are_dropped():
    tree = validate_process_tree([_node("root", None, html="<b>x</b>")], "root")
    assert set(tree[0]) == NODE_KEYS


def test_a_node_user_may_be_null():
    assert validate_process_tree([_node("root", None, user=None)], "root")[0]["user"] is None


def test_the_limits_themselves_are_accepted():
    assert len(validate_process_tree(_chain(PROCESS_TREE_MAX_DEPTH + 1), "n0")) == 9
    flat = [_node("root", None)] + [_node(f"c{i}", "root") for i in range(PROCESS_TREE_MAX_NODES - 1)]
    assert len(validate_process_tree(flat, "root")) == 16
    edge = _node("r" * 64, None, pid=0)
    assert validate_process_tree([edge], "r" * 64) is not None
    assert validate_process_tree([dict(edge, pid=2**32 - 1)], "r" * 64) is not None


# ── validate_process_tree: hostile text ──────────────────────

def test_html_stays_text():
    raw = '<img src=x onerror="alert(1)"><script>alert(2)</script>'
    tree = validate_process_tree([_node("root", None, name=raw[:60], command_line=raw, user=raw)], "root")
    assert tree[0]["command_line"] == raw
    assert tree[0]["name"] == raw[:60]
    assert tree[0]["user"] == raw


def test_bidi_and_nul_become_visible_escapes():
    tree = validate_process_tree(
        [_node("root", None, name="a\u202eexe.txt", command_line="x\x00y", user="u\u2066v")], "root",
    )
    assert tree[0]["name"] == "a\\u{202E}exe.txt"
    assert tree[0]["command_line"] == "x\\u{0000}y"
    assert tree[0]["user"] == "u\\u{2066}v"


def test_huge_strings_are_capped():
    huge = "A" * 1_000_000
    tree = validate_process_tree([_node("root", None, name=huge, command_line=huge, user=huge)], "root")
    node = tree[0]
    assert len(node["name"]) == PROCESS_NAME_MAX
    assert len(node["command_line"]) == COMMAND_LINE_MAX and node["command_line_truncated"] is True
    assert len(node["user"]) == USER_MAX


def test_a_truncated_flag_from_the_source_is_kept():
    tree = validate_process_tree([_node("root", None, command_line_truncated=True)], "root")
    assert tree[0]["command_line_truncated"] is True


# ── validate_process_tree: refused trees ─────────────────────

def _refused(nodes, alerting="root"):
    return validate_process_tree(nodes, alerting) is None


def test_a_cycle_is_refused():
    assert _refused([_node("root", None), _node("a", "b"), _node("b", "a")])


def test_a_cycle_with_no_root_is_refused():
    assert _refused([_node("a", "b"), _node("b", "a")], "a")


def test_a_node_that_is_its_own_parent_is_refused():
    assert _refused([_node("root", None), _node("a", "a")])


def test_two_roots_are_refused():
    assert _refused([_node("root", None), _node("other", None)])


def test_a_dangling_parent_is_refused():
    assert _refused([_node("root", None), _node("a", "missing")])


def test_a_duplicate_guid_is_refused():
    assert _refused([_node("root", None), _node("a", "root"), _node("a", "root")])


def test_depth_9_is_refused():
    assert _refused(_chain(PROCESS_TREE_MAX_DEPTH + 2), "n0")


def test_a_long_chain_is_refused_without_recursion():
    nodes = [_node(f"n{i}", f"n{i - 1}" if i else None) for i in range(16)]
    assert _refused(nodes, "n0")


def test_17_nodes_are_refused():
    flat = [_node("root", None)] + [_node(f"c{i}", "root") for i in range(PROCESS_TREE_MAX_NODES)]
    assert _refused(flat)


def test_an_empty_list_is_refused():
    assert _refused([])


def test_a_missing_alerting_process_is_refused():
    assert _refused([_node("root", None)], "elsewhere")


@pytest.mark.parametrize("nodes", [None, "[]", {"guid": "root"}, ("x",), 5])
def test_a_value_that_is_not_a_list_is_refused(nodes):
    assert _refused(nodes)


@pytest.mark.parametrize("alerting", [None, 5, "", "x" * 65, "a\u202eb"])
def test_a_bad_alerting_guid_is_refused(alerting):
    assert _refused([_node("root", None)], alerting)


@pytest.mark.parametrize("change", [
    {"guid": 5},
    {"guid": ""},
    {"guid": "g" * 65},
    {"guid": "a\x00b"},
    {"guid": "a\u202eb"},
    {"pid": "100"},
    {"pid": 1.0},
    {"pid": True},
    {"pid": -1},
    {"pid": 2**32},
    {"pid": None},
    {"name": 5},
    {"name": ""},
    {"name": None},
    {"command_line": None},
    {"command_line": ["a"]},
    {"user": 5},
    {"user": ["root"]},
    {"verdict": "benign"},
    {"verdict": "MALICIOUS"},
    {"verdict": None},
    {"command_line_truncated": "yes"},
    {"command_line_truncated": 1},
])
def test_a_wrong_field_is_refused(change):
    guid = change.get("guid", "root")
    node = dict(_node("root", None), **change)
    assert validate_process_tree([node], guid if isinstance(guid, str) and guid else "root") is None


@pytest.mark.parametrize("key", ["guid", "pid", "name", "command_line", "parent_guid", "verdict"])
def test_a_missing_field_is_refused(key):
    node = _node("root", None)
    del node[key]
    assert _refused([node])


def test_a_node_that_is_not_an_object_is_refused():
    assert _refused([_node("root", None), "child"])


@pytest.mark.parametrize("parent", [5, "", "p" * 65, "a\u202eb"])
def test_a_bad_parent_guid_is_refused(parent):
    assert _refused([_node("root", None), _node("a", parent)])
