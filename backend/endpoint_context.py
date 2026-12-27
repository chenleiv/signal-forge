"""Simulated endpoint context for alerts: the host, the user and the process
an alert row names ("powershell.exe on WS-DEV-014 by CORP\\j.alvarez"), the
process tree around that process, and the MITRE tactic its technique
belongs to.

Nothing here is a measurement: no EDR sensor exists in any mode, so every
endpoint carries "simulated": True. The text is still treated as untrusted,
as a real sensor's would be: endpoint_text() is applied to every string, so
a later real source gets the same limits.
"""
from __future__ import annotations

import hashlib
import random
import unicodedata

from constants import ASSET_HOSTS, ENDPOINT_CHAINS, ENDPOINT_USERS, MITRE_NAMES, MITRE_TACTICS, PROCESS_TREES

# Limits, in code points after cleaning.
HOSTNAME_MAX = 63          # one DNS label (RFC 1123)
USER_MAX = 104             # DOMAIN\user: 15 + 1 + 20 on Windows, with room
PROCESS_NAME_MAX = 64
COMMAND_LINE_MAX = 1024    # owner decision D2: bounds the alerts poll

# Process tree limits (stage 2, owner decision D2): at most 16 nodes, and a
# depth of at most 8 counted from 0 at the root. Bounds the alerts poll at
# about 16 KB of tree per alert in the worst case.
PROCESS_TREE_MAX_NODES = 16
PROCESS_TREE_MAX_DEPTH = 8
GUID_MAX = 64
PID_MAX = 2**32 - 1
PROCESS_VERDICTS = frozenset({"malicious", "suspicious", "normal"})

# Characters never shown as themselves: controls (Cc), format characters
# such as the bidi overrides U+202E and isolates (Cf), and the line and
# paragraph separators (Zl, Zp). The same categories a close summary
# refuses (schemas.py); here they are evidence, so they are shown as a
# visible escape instead of refused or dropped.
_ESCAPED_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})


def _token(c: str) -> str:
    if unicodedata.category(c) in _ESCAPED_CATEGORIES:
        return f"\\u{{{ord(c):04X}}}"
    return c


def endpoint_text(value: object, cap: int) -> tuple[str, bool]:
    """The value as safe display text and whether it was cut. Escapes the
    characters above as "\\u{202E}" text, then keeps whole tokens up to
    `cap` code points, so an escape is never cut in half. Not HTML-escaped:
    the client renders it as text."""
    out: list[str] = []
    length = 0
    for c in str(value):
        token = _token(c)
        if length + len(token) > cap:
            return "".join(out), True
        out.append(token)
        length += len(token)
    return "".join(out), False


def _rng(alert_id: str) -> random.Random:
    # Its own seed, so the alert's other random draws do not change.
    digest = hashlib.sha256(f"endpoint-{alert_id}".encode()).digest()[:4]
    return random.Random(int.from_bytes(digest, "big"))


def _guid(rng: random.Random) -> str:
    return f"p-{rng.getrandbits(64):016x}"


def mitre_fields(technique: str) -> dict:
    """The tactic and the technique name for the row; None when unknown."""
    tactic = MITRE_TACTICS.get(technique)
    return {
        "mitre_tactic_id": tactic[0] if tactic else None,
        "mitre_tactic": tactic[1] if tactic else None,
        "mitre_technique_name": MITRE_NAMES.get(technique),
    }


def _valid_guid(value: object) -> bool:
    # Non-empty text within the cap, with nothing endpoint_text would escape:
    # a guid is an identifier, so it is refused rather than rewritten.
    return (
        isinstance(value, str)
        and 0 < len(value) <= GUID_MAX
        and endpoint_text(value, GUID_MAX) == (value, False)
    )


def _clean_node(node: object) -> dict | None:
    """One node as safe display values, or None when a field has the wrong
    type or value. parent_name is filled in later from the parent node."""
    if not isinstance(node, dict) or "parent_guid" not in node:
        return None
    guid, parent_guid = node.get("guid"), node["parent_guid"]
    pid, name, command_line = node.get("pid"), node.get("name"), node.get("command_line")
    user, verdict = node.get("user"), node.get("verdict")
    truncated = node.get("command_line_truncated", False)
    if not _valid_guid(guid) or (parent_guid is not None and not _valid_guid(parent_guid)):
        return None
    # bool is an int in Python; a pid of True is refused.
    if type(pid) is not int or not 0 <= pid <= PID_MAX:
        return None
    if not isinstance(name, str) or not isinstance(command_line, str):
        return None
    if user is not None and not isinstance(user, str):
        return None
    if not isinstance(truncated, bool) or verdict not in PROCESS_VERDICTS:
        return None
    name_text = endpoint_text(name, PROCESS_NAME_MAX)[0]
    if not name_text:
        return None
    command_text, cut = endpoint_text(command_line, COMMAND_LINE_MAX)
    return {
        "guid": guid,
        "pid": pid,
        "name": name_text,
        "command_line": command_text,
        "command_line_truncated": truncated or cut,
        "parent_guid": parent_guid,
        "parent_name": None,
        "user": endpoint_text(user, USER_MAX)[0] if user is not None else None,
        "verdict": verdict,
    }


def validate_process_tree(nodes: object, alerting_guid: object) -> list[dict] | None:
    """The process tree as clean nodes in pre-order (siblings in input
    order), or None when it is not one valid tree. Applied to every tree,
    simulated ones included, so a real source later gets the same checks.

    Refused: not a list, empty or over PROCESS_TREE_MAX_NODES; a node with a
    wrong type, a bad or duplicate guid, a pid outside 0..2**32-1 or an
    unknown verdict; not exactly one root; a parent_guid naming no node; a
    node the walk from the root does not reach (a cycle, or a node that is
    its own parent); depth over PROCESS_TREE_MAX_DEPTH; no node with
    alerting_guid. Owner decision D3: an invalid tree is dropped whole, never
    pruned. The walk is a loop, not recursion, so no input can exhaust the
    stack. Every string is cleaned with endpoint_text and its cap;
    parent_name is taken from the parent node, never from the input."""
    if not isinstance(nodes, list) or not 0 < len(nodes) <= PROCESS_TREE_MAX_NODES:
        return None
    if not _valid_guid(alerting_guid):
        return None
    by_guid: dict[str, dict] = {}
    for raw in nodes:
        node = _clean_node(raw)
        if node is None or node["guid"] in by_guid:
            return None
        by_guid[node["guid"]] = node
    if alerting_guid not in by_guid:
        return None

    roots = [n for n in by_guid.values() if n["parent_guid"] is None]
    if len(roots) != 1:
        return None
    children: dict[str, list[dict]] = {guid: [] for guid in by_guid}
    for node in by_guid.values():
        parent = node["parent_guid"]
        if parent is None:
            continue
        if parent not in by_guid:
            return None
        children[parent].append(node)

    ordered: list[dict] = []
    seen: set[str] = set()
    stack: list[tuple[dict, int]] = [(roots[0], 0)]
    while stack:
        node, depth = stack.pop()
        if depth > PROCESS_TREE_MAX_DEPTH or node["guid"] in seen:
            return None
        seen.add(node["guid"])
        ordered.append(node)
        for child in reversed(children[node["guid"]]):
            child["parent_name"] = node["name"]
            stack.append((child, depth + 1))
    if len(ordered) != len(by_guid):
        return None
    return ordered


def _build_processes(rng: random.Random, technique: str, os_name: str, user: str, process: dict) -> list[dict] | None:
    """The simulated tree around the alerting process, or None when the
    technique has no tree or the tree does not fit the chain drawn.

    The alerting node is the stage 1 process (same guid, pid, name and
    command line) and its parent node has process.parent_guid. The other
    guids and pids are drawn after every stage 1 draw, so the stage 1
    fields of an alert do not change."""
    template = PROCESS_TREES.get(technique, {}).get(os_name)
    if template is None:
        return None
    alerting_index, rows = template
    parent_index = rows[alerting_index][0]
    if (
        parent_index is None
        or rows[alerting_index][1] != process["name"]
        or rows[parent_index][1] != process["parent_name"]
    ):
        return None

    account = user.rsplit("\\", 1)[-1]
    used_pids = {process["pid"]}
    nodes: list[dict] = []
    guids: list[str] = []
    for index, (_parent, name, command_line, node_user, verdict) in enumerate(rows):
        if index == alerting_index:
            guid, pid = process["guid"], process["pid"]
        else:
            guid = process["parent_guid"] if index == parent_index else _guid(rng)
            while True:
                # Windows process ids are multiples of 4.
                pid = rng.randrange(4, 60000, 4) if os_name == "windows" else rng.randint(2, 65000)
                if pid not in used_pids:
                    break
            used_pids.add(pid)
        guids.append(guid)
        nodes.append({
            "guid": guid,
            "pid": pid,
            "name": name,
            "command_line": command_line.replace("{user}", account),
            "verdict": verdict,
            "user": node_user or user,
        })
    for (parent, *_), node in zip(rows, nodes, strict=True):
        node["parent_guid"] = guids[parent] if parent is not None else None
    alerting = nodes[alerting_index]
    alerting["command_line"] = process["command_line"]
    alerting["command_line_truncated"] = process["command_line_truncated"]
    return validate_process_tree(nodes, process["guid"])


def build_endpoint(alert_id: str, technique: str, affected_asset: str) -> dict:
    """The simulated host, user and process of an alert. The host follows
    the affected asset; the process chain follows the technique. Network
    floods (no chain) have a host but no user and no process.

    process.guid and process.parent_guid identify a process start.
    processes is the process tree around it (validate_process_tree), or
    None on a network flood or when no valid tree exists; process stays
    the alerting process, the node with process.guid."""
    rng = _rng(alert_id)
    os_name, hosts = ASSET_HOSTS.get(affected_asset, ("windows", ["HOST-01"]))
    hostname, _ = endpoint_text(rng.choice(hosts), HOSTNAME_MAX)
    chains = ENDPOINT_CHAINS.get(technique, {}).get(os_name, [])
    endpoint: dict = {
        "hostname": hostname,
        "os": os_name,
        "user": None,
        "process": None,
        "processes": None,
        "simulated": True,
    }
    if not chains:
        return endpoint

    name, parent, command_line, fixed_user = rng.choice(chains)
    user = fixed_user or rng.choice(ENDPOINT_USERS[os_name])
    account = user.rsplit("\\", 1)[-1]
    command_line, truncated = endpoint_text(command_line.replace("{user}", account), COMMAND_LINE_MAX)
    # Windows process ids are multiples of 4.
    pid = rng.randrange(1000, 60000, 4) if os_name == "windows" else rng.randint(1000, 65000)
    endpoint["user"] = endpoint_text(user, USER_MAX)[0]
    endpoint["process"] = {
        "guid": _guid(rng),
        "pid": pid,
        "name": endpoint_text(name, PROCESS_NAME_MAX)[0],
        "command_line": command_line,
        "command_line_truncated": truncated,
        "parent_guid": _guid(rng),
        "parent_name": endpoint_text(parent, PROCESS_NAME_MAX)[0],
    }
    # Drawn last, from the same seed: the fields above stay as they were.
    endpoint["processes"] = _build_processes(rng, technique, os_name, user, endpoint["process"])
    return endpoint
