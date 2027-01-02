"""When updates run: one way of writing it for the helper, the web and timers of systemd."""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta

HOURS = {"1h": 1, "6h": 6, "12h": 12}
# what can be chosen for each kind, and what applies until somebody chooses
KINDS = {"app": ("day", "week", "off"), "et": ("1h", "6h", "12h", "day", "week", "off"), "lists": ("1h", "6h", "12h", "day", "week", "off"), "geo": ("day", "twice", "week", "month", "off"),
         "crl": ("1h", "6h", "12h", "day", "off"), "check": ("6h", "12h", "day", "week", "off"), "dnf": ("day", "week", "off"),
         "crs": ("day", "week", "month", "off"), "stack": ("day", "week", "month", "off"), "install": ("day", "week", "off")}
# offered when a kind that is off is switched on and had no schedule before
ON = {"crs": "day", "stack": "week", "install": "day"}
DEFAULTS = {"app": {"every": "day", "time": "05:00", "day": 0}, "et": {"every": "6h", "time": "04:00", "day": 0}, "lists": {"every": "6h", "time": "04:00", "day": 0},
            "geo": {"every": "month", "time": "04:00", "day": 2}, "crl": {"every": "6h", "time": "04:30", "day": 0}, "check": {"every": "12h", "time": "05:30", "day": 0}, "dnf": {"every": "day", "time": "06:00", "day": 0},
            "crs": {"every": "off", "time": "03:00", "day": 0}, "stack": {"every": "off", "time": "03:30", "day": 6}, "install": {"every": "off", "time": "05:15", "day": 0}}
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
RETRY = 3600                                                     # a failed download is tried again after an hour


class PlanError(ValueError):
    pass


def clean(kind: str, d: dict) -> dict:
    if kind not in KINDS or d.get("every") not in KINDS[kind]:
        raise PlanError("unknown schedule")
    t, day = str(d.get("time") or DEFAULTS[kind]["time"]), d.get("day", 0)
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", t) or type(day) is not int or not 0 <= day <= 6:
        raise PlanError("enter a valid time")
    return {"every": d["every"], "time": t, "day": day, **({"was": d["was"]} if d["every"] == "off" and d.get("was") in KINDS[kind][:-1] else {})}


def back(kind: str, p: dict) -> str:
    """How often it ran before it was switched off."""
    return p["was"] if p.get("was") in KINDS[kind][:-1] else ON.get(kind) or DEFAULTS[kind]["every"]


def _fits(p: dict, t: datetime) -> bool:
    e = p["every"]
    return e == "day" or e == "week" and t.weekday() == p["day"] or e == "twice" and (t.weekday() - p["day"]) % 7 in (0, 3) or e == "month" and t.day == 3


def _at(p: dict, now: datetime, step: int) -> datetime:
    """The nearest planned moment before (step -1) or after (step 1) now."""
    h, m = map(int, p["time"].split(":"))
    for i in range(40):
        t = (now + timedelta(days=step * i)).replace(hour=h, minute=m, second=0, microsecond=0)
        if _fits(p, t) and (t <= now if step < 0 else t > now):
            return t
    raise PlanError("unknown schedule")


def due(p: dict, last: float, failed: bool = False, now: float | None = None) -> bool:
    """Is it time? `last` is the last attempt, which did not succeed when `failed`."""
    now = time.time() if now is None else now
    if p["every"] == "off":
        return False
    if failed and now - last >= RETRY or last > now + 86400:     # the clock of the server was wrong
        return True
    if p["every"] in HOURS:
        return now - last >= HOURS[p["every"]] * 3600
    return last < _at(p, datetime.fromtimestamp(now), -1).timestamp()


def following(p: dict, last: float, failed: bool = False, now: float | None = None) -> int:
    """The next run, 0 when there is none."""
    now = time.time() if now is None else now
    if p["every"] == "off":
        return 0
    if due(p, last, failed, now):
        return int(now)
    t = last + HOURS[p["every"]] * 3600 if p["every"] in HOURS else _at(p, datetime.fromtimestamp(now), 1).timestamp()
    return int(min(t, last + RETRY) if failed else t)


def calendar(p: dict) -> str:
    """The same for a timer of systemd."""
    day = {"day": "", "week": DAYS[p["day"]] + " ", "twice": ",".join(sorted((DAYS[p["day"]], DAYS[(p["day"] + 3) % 7]), key=DAYS.index)) + " ", "month": ""}[p["every"]]
    return f"{day}*-*-{'03' if p['every'] == 'month' else '*'} {p['time']}:00"


def from_calendar(lines: list[str]) -> dict | None:
    """A schedule of a timer, None when it is one that cannot be chosen here."""
    if len(lines) != 1:
        return None
    m = re.fullmatch(r"(?:([A-Z][a-z]{2}(?:,[A-Z][a-z]{2})?) )?\*-\*-(\*|03) (\d\d:\d\d):00", lines[0].strip())
    if not m:
        return None
    d = [DAYS.index(x) for x in m[1].split(",") if x in DAYS] if m[1] else []
    if m[2] == "03":
        return None if d else {"every": "month", "time": m[3], "day": 0}
    if not d:
        return {"every": "day", "time": m[3], "day": 0}
    if len(d) == 1:
        return {"every": "week", "time": m[3], "day": d[0]}
    a, b = d
    first = a if (b - a) % 7 == 3 else b if (a - b) % 7 == 3 else None
    return None if first is None else {"every": "twice", "time": m[3], "day": first}
