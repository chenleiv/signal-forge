"""Simulated endpoint context for alerts: the host, the user and the process
an alert row names ("powershell.exe on WS-DEV-014 by CORP\\j.alvarez"), and
the MITRE tactic its technique belongs to.

Nothing here is a measurement: no EDR sensor exists in any mode, so every
endpoint carries "simulated": True. The text is still treated as untrusted,
as a real sensor's would be: endpoint_text() is applied to every string, so
a later real source gets the same limits.
"""
from __future__ import annotations

import hashlib
import random
import unicodedata

from constants import ASSET_HOSTS, ENDPOINT_CHAINS, ENDPOINT_USERS, MITRE_NAMES, MITRE_TACTICS

# Limits, in code points after cleaning.
HOSTNAME_MAX = 63          # one DNS label (RFC 1123)
USER_MAX = 104             # DOMAIN\user: 15 + 1 + 20 on Windows, with room
PROCESS_NAME_MAX = 64
COMMAND_LINE_MAX = 1024    # owner decision D2: bounds the alerts poll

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


def build_endpoint(alert_id: str, technique: str, affected_asset: str) -> dict:
    """The simulated host, user and process of an alert. The host follows
    the affected asset; the process chain follows the technique. Network
    floods (no chain) have a host but no user and no process.

    process.guid and process.parent_guid identify a process start, so a
    later process tree can link processes without reworking this shape."""
    rng = _rng(alert_id)
    os_name, hosts = ASSET_HOSTS.get(affected_asset, ("windows", ["HOST-01"]))
    hostname, _ = endpoint_text(rng.choice(hosts), HOSTNAME_MAX)
    chains = ENDPOINT_CHAINS.get(technique, {}).get(os_name, [])
    endpoint: dict = {
        "hostname": hostname,
        "os": os_name,
        "user": None,
        "process": None,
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
    return endpoint
