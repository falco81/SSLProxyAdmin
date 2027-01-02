"""The database of the web application: accounts, sessions, settings and the log of what was done."""
from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import time

DB = os.environ.get("SPA_DB", "/var/lib/sslproxyadmin/web.db")
SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE, password TEXT, role TEXT, active INTEGER DEFAULT 1, totp TEXT DEFAULT '', prefs TEXT DEFAULT '{}', created INTEGER, last INTEGER);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user INTEGER REFERENCES users(id) ON DELETE CASCADE, ip TEXT, agent TEXT, at INTEGER, seen INTEGER, sudo INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at INTEGER, user TEXT, ip TEXT, action TEXT, detail TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS names(ip TEXT PRIMARY KEY, name TEXT, until INTEGER);
"""


@contextlib.contextmanager
def connect():
    c = sqlite3.connect(DB, timeout=20)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    try:
        with c:
            yield c
    finally:
        c.close()


def init():
    with connect() as c:
        c.executescript(SCHEMA)


def one(c, sql, *a):
    r = c.execute(sql, a).fetchone()
    return dict(r) if r else None


def rows(c, sql, *a):
    return [dict(r) for r in c.execute(sql, a)]


def setting(k, v=None):
    with connect() as c:
        if v is not None:
            c.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, v))
            return v
        r = one(c, "SELECT v FROM settings WHERE k=?", k)
        return r["v"] if r else ""


def get(k, default: dict) -> dict:
    """A group of settings stored as JSON, completed from the default."""
    v = setting(k)
    return {**default, **(json.loads(v) if v else {})}


def put(k, v: dict) -> None:
    setting(k, json.dumps(v))


def audit(c, user, ip, action, detail=""):
    c.execute("INSERT INTO audit(at,user,ip,action,detail) VALUES(?,?,?,?,?)", (int(time.time()), user, ip, action, str(detail)[:1000]))
    c.execute("DELETE FROM audit WHERE id < (SELECT MAX(id) FROM audit) - 20000")
