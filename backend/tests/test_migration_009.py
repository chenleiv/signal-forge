"""Migration 009 (case verdict columns) run for real with Alembic on a
temporary SQLite file: it only adds four nullable columns, keeps every
existing row (closed cases get NULL: "No verdict"), and its downgrade removes
exactly those columns and keeps the rows."""
from __future__ import annotations
import os
import pathlib
import sqlite3
import subprocess
import sys

BACKEND = pathlib.Path(__file__).resolve().parents[1]
NEW_COLUMNS = {"verdict", "summary", "closed_by", "closed_at"}


def _alembic(db_file: pathlib.Path, *args: str) -> None:
    env = {**os.environ, "DATABASE_URL": f"sqlite+aiosqlite:///{db_file}"}
    result = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=BACKEND, env=env,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr[-2000:]


def _columns(db_file: pathlib.Path) -> set[str]:
    with sqlite3.connect(db_file) as conn:
        return {row[1] for row in conn.execute("PRAGMA table_info(incidents)")}


def _rows(db_file: pathlib.Path) -> list[tuple]:
    with sqlite3.connect(db_file) as conn:
        return conn.execute("SELECT id, status, title FROM incidents ORDER BY id").fetchall()


def test_009_adds_nullable_columns_and_keeps_rows_then_downgrades(tmp_path):
    db_file = tmp_path / "m.db"
    _alembic(db_file, "upgrade", "008")
    assert not NEW_COLUMNS & _columns(db_file)
    with sqlite3.connect(db_file) as conn:
        conn.executemany(
            "INSERT INTO incidents (id, title, status, severity, attack_type, event_count, mitre_tags,"
            " created_at, updated_at) VALUES (?, ?, ?, 'high', 'SQLi', 1, '[]',"
            " '2026-12-01T00:00:00+00:00', '2026-12-01T00:00:00+00:00')",
            [("INC-2001", "open case", "open"), ("INC-2002", "closed before 009", "closed")],
        )
    before = _rows(db_file)

    _alembic(db_file, "upgrade", "head")
    assert NEW_COLUMNS <= _columns(db_file)
    assert _rows(db_file) == before
    with sqlite3.connect(db_file) as conn:
        values = conn.execute("SELECT verdict, summary, closed_by, closed_at FROM incidents").fetchall()
        assert values == [(None, None, None, None)] * 2
        nullable = {row[1]: row[3] == 0 for row in conn.execute("PRAGMA table_info(incidents)")}
    assert all(nullable[c] for c in NEW_COLUMNS)

    _alembic(db_file, "downgrade", "008")
    assert not NEW_COLUMNS & _columns(db_file)
    assert _rows(db_file) == before


def test_009_is_the_head_and_follows_008():
    text = (BACKEND / "alembic" / "versions" / "009_incident_close_verdict.py").read_text()
    assert "revision = '009'" in text and "down_revision = '008'" in text
    heads = [p for p in (BACKEND / "alembic" / "versions").glob("*.py") if "down_revision = '009'" in p.read_text()]
    assert heads == []
