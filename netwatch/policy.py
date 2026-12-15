"""Notification policy: who gets told what, and how loudly.

The rule this module enforces: a push means "you need to do something".
Everything else goes to the dashboard and the daily digest.

Three channels, quietest wins:
  push    — sent to ntfy now
  digest  — recorded, listed in the daily digest, never pushed
  mute    — silent AND hands-off: no notifications, no remediation

Sources of quiet:
  - rules (per check key / prefix / glob): mute or digest, optionally timed
  - maintenance mode: everything behaves as muted until it ends
  - per-incident acknowledge / snooze: that incident drops to digest
"""
from __future__ import annotations

import fnmatch
import time

from .config import Config
from .db import Database

PUSH, DIGEST, MUTE = "push", "digest", "mute"
_RANK = {PUSH: 0, DIGEST: 1, MUTE: 2}


# -- pure helpers (unit-tested without I/O) ----------------------------------------

def quieter(a: str, b: str) -> str:
    """The quieter of two channels."""
    return a if _RANK[a] >= _RANK[b] else b


def pattern_matches(pattern: str, key: str) -> bool:
    """A rule matches its exact key, anything namespaced under it
    (`docker` covers `docker.container.plex`), or an fnmatch glob."""
    pattern = pattern.strip()
    if not pattern:
        return False
    return (key == pattern or key.startswith(pattern + ".")
            or fnmatch.fnmatchcase(key, pattern))


def route_for(key: str, rules: list[dict], now: float) -> str:
    best = PUSH
    for rule in rules:
        if rule.get("until") is not None and rule["until"] <= now:
            continue
        if not pattern_matches(rule["pattern"], key):
            continue
        if rule["mode"] == MUTE:
            return MUTE
        if rule["mode"] == DIGEST:
            best = DIGEST
    return best


def reminder_gap_hours(count: int, base_hours: float) -> float | None:
    """Decaying "still open" reminders: one after base_hours, one a day
    later, then none — the daily digest keeps listing it instead."""
    if base_hours <= 0:
        return None
    if count <= 0:
        return base_hours
    if count == 1:
        return max(24.0, base_hours)
    return None


def streak_step(streak: int, active: bool) -> int:
    """Consecutive-run counter: positive while active, negative while not."""
    if active:
        return streak + 1 if streak > 0 else 1
    return streak - 1 if streak < 0 else -1


def digest_due(now: float, last_sent: float, hour: int) -> bool:
    """True once per day, at or after `hour` local time."""
    if hour < 0 or hour > 23:
        return False
    lt = time.localtime(now)
    scheduled = time.mktime(
        (lt.tm_year, lt.tm_mon, lt.tm_mday, hour, 0, 0, 0, 0, -1)
    )
    return now >= scheduled and last_sent < scheduled


# -- database-backed policy ---------------------------------------------------------

class Policy:
    """Stateless view over the rules table and maintenance flag."""

    MAINTENANCE_KEY = "maintenance_until"

    def __init__(self, db: Database, cfg: Config):
        self.db = db
        self.cfg = cfg

    # rules ---------------------------------------------------------------------

    def rules(self, now: float | None = None) -> list[dict]:
        now = now or time.time()
        return self.db.query(
            "SELECT * FROM rules WHERE until IS NULL OR until > ? ORDER BY created DESC",
            (now,),
        )

    def add_rule(self, pattern: str, mode: str, hours: float | None = None,
                 note: str = "") -> dict:
        pattern = pattern.strip()
        if not pattern:
            raise ValueError("pattern is required")
        if mode not in (MUTE, DIGEST):
            raise ValueError("mode must be mute or digest")
        now = time.time()
        until = now + hours * 3600 if hours and hours > 0 else None
        # One rule per (pattern, mode): re-adding replaces the old expiry.
        self.db.execute("DELETE FROM rules WHERE pattern=? AND mode=?", (pattern, mode))
        cur = self.db.execute(
            "INSERT INTO rules (pattern, mode, until, created, note) VALUES (?,?,?,?,?)",
            (pattern, mode, until, now, note[:200]),
        )
        return self.db.query_one("SELECT * FROM rules WHERE id=?", (cur.lastrowid,))

    def remove_rule(self, rule_id: int) -> bool:
        return self.db.execute("DELETE FROM rules WHERE id=?", (rule_id,)).rowcount > 0

    # maintenance ---------------------------------------------------------------

    def maintenance_until(self, now: float | None = None) -> float:
        now = now or time.time()
        until = float(self.db.kv_get(self.MAINTENANCE_KEY) or 0)
        return until if until > now else 0.0

    def set_maintenance(self, hours: float) -> float:
        until = time.time() + max(0.0, hours) * 3600
        self.db.kv_set(self.MAINTENANCE_KEY, str(until))
        return until

    def clear_maintenance(self) -> None:
        self.db.kv_set(self.MAINTENANCE_KEY, "0")

    # decisions -----------------------------------------------------------------

    def route(self, key: str, now: float | None = None) -> str:
        now = now or time.time()
        if self.maintenance_until(now):
            return MUTE
        return route_for(key, self.rules(now), now)

    @staticmethod
    def incident_quiet(inc: dict, now: float) -> bool:
        """Acknowledged or snoozed by the user."""
        return bool(inc.get("acked")) or (inc.get("snoozed_until") or 0) > now

    def incident_channel(self, inc: dict | None, now: float | None = None) -> str:
        if not inc:
            return PUSH
        now = now or time.time()
        channel = self.route(inc["key"], now)
        if channel == PUSH and self.incident_quiet(inc, now):
            return DIGEST
        return channel

    # incident controls ----------------------------------------------------------

    def ack(self, incident_id: int) -> None:
        self.db.execute(
            "UPDATE incidents SET acked=?, snoozed_until=NULL WHERE id=?",
            (time.time(), incident_id),
        )

    def unack(self, incident_id: int) -> None:
        self.db.execute(
            "UPDATE incidents SET acked=NULL, snoozed_until=NULL WHERE id=?",
            (incident_id,),
        )

    def snooze(self, incident_id: int, hours: float) -> float:
        until = time.time() + hours * 3600
        self.db.execute(
            "UPDATE incidents SET snoozed_until=? WHERE id=?", (until, incident_id)
        )
        return until
