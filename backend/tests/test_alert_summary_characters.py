"""A close summary refuses format characters (Unicode Cf, except the zero
width joiner) and the line and paragraph separators (Zl, Zp), like control
characters, and counts its length in code points: 280 emoji fit, 281 do
not, and a raw value over 1000 code points gets the raw-length message."""
from __future__ import annotations

from collections import deque

import pytest

import store
from schemas import alert_summary_problem
from tests.conftest import session_client


@pytest.fixture
def alerts(monkeypatch):
    q: deque = deque()
    monkeypatch.setattr(store, "alerts_store", q)
    from routers import alerts as alerts_router
    monkeypatch.setattr(alerts_router, "alerts_store", q)
    return q


def _close(summary: str):
    a = store._create_alert("test", "SQLi", "high", "9.9.9.9", "close")
    r = session_client("alice", "analyst").patch(
        f"/api/alerts/{a['id']}", json={"status": "dismissed", "verdict": "benign", "summary": summary})
    return a, r


@pytest.mark.parametrize("char", [
    "‎",   # left-to-right mark (Cf)
    "‏",   # right-to-left mark (Cf)
    "؜",   # Arabic letter mark (Cf)
    "​",   # zero width space (Cf)
    " ",   # line separator (Zl)
    " ",   # paragraph separator (Zp)
    "﻿",   # zero width no-break space (Cf)
    "­",   # soft hyphen (Cf)
    "\U000e0041",  # tag letter A (Cf)
])
def test_format_and_separator_characters_are_refused(alerts, char):
    a, r = _close(f"before{char}after")
    assert r.status_code == 422
    assert "control characters" in r.text
    assert a["status"] == "new"


def test_the_zero_width_joiner_is_allowed_for_emoji_sequences(alerts):
    family = "\U0001f468‍\U0001f469‍\U0001f467"
    a, r = _close(f"Reported by {family}")
    assert r.status_code == 200
    assert a["summary"] == f"Reported by {family}"


def test_280_emoji_fit_and_281_do_not(alerts):
    a, r = _close("\U0001f600" * 280)
    assert r.status_code == 200
    assert a["summary"] == "\U0001f600" * 280
    _, r = _close("\U0001f600" * 281)
    assert r.status_code == 422
    assert "summary is limited to 280 characters" in r.text


def test_a_raw_summary_over_1000_code_points_gets_the_raw_length_message(alerts):
    # 1000 emoji are 2000 UTF-16 units but 1000 code points: past the raw
    # check, refused by the 280 limit after trimming.
    _, r = _close("\U0001f600" * 1000)
    assert r.status_code == 422
    assert "summary is limited to 280 characters" in r.text
    _, r = _close("\U0001f600" * 1001)
    assert r.status_code == 422
    assert r.json()["detail"][0]["msg"] == "String should have at most 1000 characters"


def test_plain_text_and_spaces_are_still_allowed():
    assert alert_summary_problem("Known scanner, 10.0.0.1 é中") is None
