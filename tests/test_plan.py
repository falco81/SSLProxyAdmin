"""Schedules of updates: when something is due, the next run, and timers of systemd."""
import os, sys
from datetime import datetime
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sslproxyadmin import plan  # noqa: E402

fails = 0


def ok(what, x):
    global fails
    fails += not x
    print("ok" if x else "FAILED", what)


def bad(k, d):
    try:
        plan.clean(k, d)
    except plan.PlanError:
        return True
    return False


T = lambda *a: datetime(*a).timestamp()
now = T(2026, 5, 6, 12, 0)                                       # Wednesday
h, d = {"every": "6h", "time": "04:00", "day": 0}, {"every": "day", "time": "04:00", "day": 0}
ok("hours", plan.due(h, now - 6 * 3600, now=now) and not plan.due(h, now - 5 * 3600, now=now) and plan.following(h, now - 3600, now=now) == now + 5 * 3600)
ok("day", plan.due(d, T(2026, 5, 6, 3, 59), now=now) and not plan.due(d, T(2026, 5, 6, 4, 0), now=now) and plan.following(d, T(2026, 5, 6, 4), now=now) == T(2026, 5, 7, 4))
ok("before the time", not plan.due(d, T(2026, 5, 5, 5), now=T(2026, 5, 6, 3)))
w = {**d, "every": "week", "day": 2}
ok("week", plan.due(w, T(2026, 5, 5, 4), now=now) and plan.following(w, now, now=now) == T(2026, 5, 13, 4))
w = {**d, "every": "twice", "day": 2}
ok("twice a week", plan.following(w, now, now=now) == T(2026, 5, 9, 4) and plan.following(w, T(2026, 5, 9, 5), now=T(2026, 5, 9, 5)) == T(2026, 5, 13, 4))
m = {**d, "every": "month"}
ok("month", plan.following(m, now, now=now) == T(2026, 6, 3, 4) and plan.due(m, T(2026, 5, 2), now=now) and plan.following(m, T(2026, 12, 4), now=T(2026, 12, 4)) == T(2027, 1, 3, 4))
ok("off", not plan.due({**d, "every": "off"}, 0, True, now) and plan.following({**d, "every": "off"}, 0, now=now) == 0)
ok("a failed one again after an hour", plan.due(d, now - 3600, True, now) and not plan.due(d, now - 60, True, now) and plan.following(d, now - 60, True, now) == now - 60 + 3600)
ok("never run", plan.due(d, 0, now=now) and plan.following(d, 0, now=now) == now)
for k in plan.KINDS:
    ok("default " + k, plan.clean(k, plan.DEFAULTS[k]) == plan.DEFAULTS[k])
ok("switching on again", plan.back("et", {"was": "week"}) == "week" and plan.back("stack", {}) == "week" and plan.back("et", {"was": "off"}) == "6h" and plan.clean("et", {"every": "off", "was": "1h"})["was"] == "1h" and "was" not in plan.clean("et", {"every": "day", "was": "1h"}))
for e in ("day", "week", "twice", "month"):
    for i in range(7):
        p = {"every": e, "time": "04:05", "day": i if e in ("week", "twice") else 0}
        ok(f"timer {e} {i}", plan.from_calendar([plan.calendar(p)]) == p)
ok("timers from packages", plan.from_calendar(["Wed,Sat *-*-* 04:00:00"]) == {"every": "twice", "time": "04:00", "day": 2} and plan.from_calendar(["hourly"]) is None and plan.from_calendar(["*-*-* 04:00:00", "*-*-* 05:00:00"]) is None)
ok("refused", bad("dnf", {"every": "1h"}) and bad("x", {"every": "day"}) and bad("et", {"every": "day", "time": "24:00"}) and bad("et", {"every": "week", "day": 7}) and bad("et", {"every": "day", "time": "04:00\n[Service]"}))
sys.exit(1 if fails else 0)
