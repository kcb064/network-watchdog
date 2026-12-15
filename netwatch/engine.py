"""Health engine: state machine with hysteresis + flap detection, incident
lifecycle, scheduling of collectors, predictions, reminders, and cleanup."""
from __future__ import annotations

import asyncio
import json
import logging
import random
import secrets
import time
from typing import Any

import httpx

from .config import Config, StateConfig
from .db import Database
from .digest import build_digest
from .models import FAIL, OK, WARN, CheckResult, CollectorOutput
from .notify import human_duration
from .policy import DIGEST, MUTE, PUSH, Policy, digest_due, reminder_gap_hours

log = logging.getLogger("netwatch.engine")


# --------------------------------------------------------------------------
# Pure state-machine logic (unit-tested without I/O)
# --------------------------------------------------------------------------

def new_state_row(key: str, now: float) -> dict[str, Any]:
    return {
        "key": key, "status": OK, "severity": "critical", "since": now,
        "message": "", "fails": 0, "oks": 0, "flapping": 0,
        "transitions": [], "incident_id": None, "last_seen": now, "meta": {},
    }


def incident_severity(result: CheckResult) -> str:
    if result.status == FAIL and result.severity == "critical":
        return "critical"
    return "warn"


def apply_result(
    row: dict[str, Any], result: CheckResult, now: float, cfg: StateConfig
) -> list[tuple[str, Any]]:
    """Mutates row, returns lifecycle events:
    ("open", severity) ("close", None) ("escalate", severity)
    ("flap_start", None) ("flap_end", None)
    """
    events: list[tuple[str, Any]] = []
    prev = row["status"]
    row["last_seen"] = now
    row["message"] = result.message
    row["meta"] = result.meta

    if result.status != prev:
        row["transitions"].append(now)
        row["since"] = now

    window_start = now - cfg.flap_window_minutes * 60
    row["transitions"] = [t for t in row["transitions"] if t >= window_start]

    if not row["flapping"] and len(row["transitions"]) >= cfg.flap_threshold:
        row["flapping"] = 1
        events.append(("flap_start", None))
    elif row["flapping"]:
        last_change = max(row["transitions"]) if row["transitions"] else 0
        if now - last_change >= cfg.flap_calm_minutes * 60:
            row["flapping"] = 0
            events.append(("flap_end", None))

    row["status"] = result.status
    if result.status == OK:
        row["oks"] += 1
        row["fails"] = 0
    else:
        row["fails"] += 1
        row["oks"] = 0

    not_ok = result.status in (WARN, FAIL)
    sev = incident_severity(result)

    if not_ok and row["incident_id"] is None and row["fails"] >= cfg.open_after:
        row["severity"] = sev
        events.append(("open", sev))
    elif not_ok and row["incident_id"] is not None:
        if sev == "critical" and row["severity"] != "critical":
            row["severity"] = sev
            events.append(("escalate", sev))
    elif result.status == OK and row["incident_id"] is not None and row["oks"] >= cfg.close_after:
        events.append(("close", None))

    return events


def find_root_cause(meta: dict, open_keys: set[str]) -> str | None:
    """If a declared dependency already has an open incident, attribute to it."""
    for dep in meta.get("depends_on", []):
        if dep in open_keys:
            return dep
    return None


# --------------------------------------------------------------------------
# Engine (I/O orchestration)
# --------------------------------------------------------------------------

class Engine:
    def __init__(self, db: Database, cfg: Config, notifier, remediator, collectors: dict,
                 analyst=None):
        self.db = db
        self.cfg = cfg
        self.notifier = notifier
        self.remediator = remediator
        self.collectors = collectors  # id -> collector instance
        self.analyst = analyst
        self.policy = Policy(db, cfg)
        self._tasks: list[asyncio.Task] = []
        self.started = time.time()

    # -- persistence helpers --------------------------------------------------

    def _load_row(self, key: str, now: float) -> dict[str, Any]:
        raw = self.db.query_one("SELECT * FROM check_states WHERE key=?", (key,))
        if not raw:
            return new_state_row(key, now)
        raw["transitions"] = json.loads(raw["transitions"])
        raw["meta"] = json.loads(raw["meta"])
        return raw

    def _save_row(self, row: dict[str, Any]) -> None:
        self.db.execute(
            """INSERT INTO check_states
               (key,status,severity,since,message,fails,oks,flapping,transitions,
                incident_id,last_seen,meta)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(key) DO UPDATE SET
                 status=excluded.status, severity=excluded.severity, since=excluded.since,
                 message=excluded.message, fails=excluded.fails, oks=excluded.oks,
                 flapping=excluded.flapping, transitions=excluded.transitions,
                 incident_id=excluded.incident_id, last_seen=excluded.last_seen,
                 meta=excluded.meta""",
            (
                row["key"], row["status"], row["severity"], row["since"], row["message"],
                row["fails"], row["oks"], row["flapping"], json.dumps(row["transitions"]),
                row["incident_id"], row["last_seen"], json.dumps(row["meta"]),
            ),
        )

    def open_incident_keys(self) -> set[str]:
        rows = self.db.query("SELECT key FROM incidents WHERE closed IS NULL")
        return {r["key"] for r in rows}

    def _incident(self, incident_id: int | None) -> dict | None:
        if incident_id is None:
            return None
        return self.db.query_one("SELECT * FROM incidents WHERE id=?", (incident_id,))

    # -- incident lifecycle ----------------------------------------------------

    def open_incident(
        self, key: str, kind: str, severity: str, title: str, detail: str,
        root_cause: str | None = None,
    ) -> int:
        """Record a new incident. Nobody has been told yet (last_notified=0):
        whoever announces it calls mark_notified()."""
        now = time.time()
        cur = self.db.execute(
            "INSERT INTO incidents (key,kind,severity,title,detail,opened,root_cause,"
            "last_notified,token) VALUES (?,?,?,?,?,?,?,0,?)",
            (key, kind, severity, title, detail, now, root_cause,
             secrets.token_urlsafe(18)),
        )
        inc_id = cur.lastrowid
        log.warning("incident OPEN [%s] %s: %s", severity, title, detail)
        return inc_id

    def mark_notified(self, incident_id: int, now: float) -> None:
        self.db.execute(
            "UPDATE incidents SET last_notified=?, hold_until=NULL WHERE id=?",
            (now, incident_id),
        )

    def _hold(self, incident_id: int, until: float) -> None:
        """Defer the open alert: it is sent only if the incident is still
        open (and allowed to push) once `until` has passed."""
        self.db.execute(
            "UPDATE incidents SET hold_until=? WHERE id=?", (until, incident_id)
        )

    def close_incident(self, incident_id: int) -> dict | None:
        inc = self.db.query_one("SELECT * FROM incidents WHERE id=?", (incident_id,))
        if not inc or inc["closed"]:
            return inc
        now = time.time()
        self.db.execute("UPDATE incidents SET closed=? WHERE id=?", (now, incident_id))
        inc["closed"] = now
        log.info("incident CLOSE %s", inc["title"])
        return inc

    def _recent_opens(self, key: str, now: float, exclude: int) -> int:
        window = self.cfg.state.recurrence_window_hours * 3600
        row = self.db.query_one(
            "SELECT COUNT(*) AS n FROM incidents WHERE key=? AND opened>=? AND id!=?",
            (key, now - window, exclude),
        )
        return row["n"] if row else 0

    # -- check processing -------------------------------------------------------

    async def process_output(self, collector_id: str, out: CollectorOutput) -> None:
        now = time.time()
        if out.samples:
            self.db.add_samples(
                [(now, s.metric, json.dumps(s.labels), float(s.value)) for s in out.samples]
            )
        for check in out.checks:
            await self._apply_check(check, now)
        for ev in out.events:
            self.notifier.event(ev.key, ev.title, ev.message, ev.severity,
                                ev.dedup_minutes, channel=self.policy.route(ev.key, now))

    async def _apply_check(self, result: CheckResult, now: float) -> None:
        row = self._load_row(result.key, now)
        was_flapping = bool(row["flapping"])
        events = apply_result(row, result, now, self.cfg.state)

        name = result.meta.get("name") or result.key
        route = self.policy.route(result.key, now)

        for kind, arg in events:
            if kind == "flap_start":
                self.notifier.unstable(
                    result.key, name,
                    self._unstable_text(
                        name, f"changed state {len(row['transitions'])} times in the "
                              f"last {self.cfg.state.flap_window_minutes} min"),
                    inc=self._incident(row["incident_id"]), channel=route,
                )
            elif kind == "flap_end":
                self.notifier.raw(
                    title=f"{name} stabilized",
                    message=f"{name} has been stable for {self.cfg.state.flap_calm_minutes} "
                            f"min (now: {row['status']}).",
                    priority=1, tags=["white_check_mark"],
                    channel=MUTE if route == MUTE else DIGEST,
                )
            elif kind == "open":
                await self._on_open(row, result, arg, now, route,
                                    flapping=was_flapping or bool(row["flapping"]))
            elif kind == "escalate":
                self.db.execute(
                    "UPDATE incidents SET severity=? WHERE id=?", (arg, row["incident_id"])
                )
                inc = self._incident(row["incident_id"])
                if inc and inc["last_notified"] > 0:
                    channel = self.policy.incident_channel(inc, now)
                    self.notifier.incident_escalated(inc, result.message, channel=channel)
                    if channel == PUSH:
                        self.mark_notified(inc["id"], now)
                elif inc and inc["hold_until"] is not None:
                    self._hold(inc["id"], now)  # critical now: stop waiting
            elif kind == "close":
                self._on_close(row, now, route)

        if row["incident_id"] is not None and row["status"] != OK:
            await self._tend_open(row, result, now, route)

        self._save_row(row)

    def _unstable_text(self, name: str, what: str) -> str:
        hold = self.cfg.state.quiet_hold_minutes
        return (f"{name} {what}. Brief drops now go to the daily digest instead of "
                f"alerting each time; you will still be told if it stays down longer "
                f"than {hold:.0f} min. Automatic fixes keep running.")

    async def _on_open(self, row, result: CheckResult, severity: str, now: float,
                       route: str, flapping: bool) -> None:
        name = result.meta.get("name") or result.key
        root = find_root_cause(result.meta, self.open_incident_keys())
        title = f"{name} {'DOWN' if result.status == FAIL else 'degraded'}"
        inc_id = self.open_incident(
            result.key, result.meta.get("kind", "availability"), severity,
            title, result.message, root_cause=root,
        )
        row["incident_id"] = inc_id
        if root is not None:
            return  # quiet: the root-cause incident drives fixing/notifying
        inc = self._incident(inc_id)

        if route == MUTE:
            # Muted or in maintenance: say nothing, touch nothing. If it is
            # still open when the mute lifts, it is announced then.
            self._hold(inc_id, now)
            return
        if route == DIGEST:
            self.notifier.incident_opened(inc, result, channel=DIGEST)
            return  # _tend_open still runs fully-automatic fixes

        scfg = self.cfg.state
        recent = self._recent_opens(result.key, now, exclude=inc_id)
        recurring = scfg.recurrence_threshold > 0 and recent + 1 >= scfg.recurrence_threshold
        if flapping or recurring:
            # Keeps bouncing: one heads-up a day, and this drop only alerts
            # if it outlasts the hold.
            self._hold(inc_id, now + scfg.quiet_hold_minutes * 60)
            if recurring:
                self.notifier.unstable(
                    result.key, name,
                    self._unstable_text(
                        name, f"has gone down {recent + 1} times in the last "
                              f"{scfg.recurrence_window_hours:.0f} h"),
                    inc=inc,
                )
            return

        plan = await self.remediator.consider(inc, result)
        if plan and plan[0] == "auto" and severity != "critical":
            # A warning with an automatic fix: hold the alert while the fix
            # gets its chance. Works -> one quiet "self-healed"; fails or
            # doesn't help -> one alert that says so.
            self._hold(inc_id, now + self.cfg.remediation.verify_minutes * 60 + 120)
            await self.remediator.execute(plan[1])
            return
        await self._announce(inc, result, plan, now)

    async def _announce(self, inc: dict, result: CheckResult, plan, now: float,
                        note: str = "") -> None:
        """Tell the user about an open incident — exactly once."""
        self.mark_notified(inc["id"], now)
        if plan is None:
            self.notifier.incident_opened(inc, result, note=note)
        elif plan[0] == "auto":
            self.notifier.incident_opened(
                inc, result, fix_note=f"Auto-fix: {plan[1]['label']}", note=note)
            await self.remediator.execute(plan[1])
        elif plan[0] == "approve":
            self.notifier.incident_opened(inc, result, approval=plan[1], note=note)
        elif plan[0] == "off":
            self.notifier.incident_opened(
                inc, result, fix_note=f"Suggested fix: {plan[1]}", note=note)
        if inc["severity"] == "critical" and self.analyst:
            self.analyst.spawn(inc["id"], "incident_opened")

    async def _tend_open(self, row, result: CheckResult, now: float, route: str) -> None:
        """Every poll while an incident is open: release a held alert once it
        is due, and re-consider fixes (retry after backoff, the next rung of a
        fallback chain, a grace period elapsing). consider() itself gates on
        what was already tried, offered or refused."""
        inc = self._incident(row["incident_id"])
        if not inc or inc["root_cause"]:
            return
        if route == MUTE:
            return
        quiet = route == DIGEST or self.policy.incident_quiet(inc, now)
        announced = inc["last_notified"] > 0
        held = not announced and inc["hold_until"] is not None

        if held and now >= inc["hold_until"] and not quiet:
            note = f"Down for {human_duration(now - inc['opened'])}."
            tried = self.db.query_one(
                "SELECT label, status FROM actions WHERE incident_id=? "
                "AND executed IS NOT NULL ORDER BY executed DESC LIMIT 1", (inc["id"],),
            )
            if tried:
                note += f" Already tried: {tried['label']} ({tried['status']})."
            plan = await self.remediator.consider(inc, result)
            await self._announce(inc, result, plan, now, note=note)
            return

        # Approval requests are only worth creating when they can be delivered
        # and the user already knows what they are about.
        auto_only = bool(row["flapping"]) or quiet or not announced
        plan = await self.remediator.consider(inc, result, auto_only=auto_only)
        if plan and plan[0] == "auto":
            await self.remediator.execute(plan[1])
        elif plan and plan[0] == "approve":
            self.notifier.fix_offer(inc, plan[1])
            self.db.execute(
                "UPDATE incidents SET last_notified=? WHERE id=?", (now, inc["id"])
            )

    def _on_close(self, row, now: float, route: str) -> None:
        inc = self.close_incident(row["incident_id"])
        row["incident_id"] = None
        if not inc or inc["root_cause"]:
            return
        if inc["last_notified"] > 0:
            # They were told it broke, so tell them it is fixed — quietly if
            # they had already acknowledged or snoozed it.
            self.notifier.incident_closed(
                inc, self._recent_action_annotation(inc["id"]), channel=route,
                low=self.policy.incident_quiet(inc, now),
            )
            return
        fix = self.db.query_one(
            "SELECT label FROM actions WHERE incident_id=? AND status='succeeded' "
            "AND executed IS NOT NULL ORDER BY executed DESC LIMIT 1", (inc["id"],),
        )
        if fix:
            self.notifier.self_healed(inc, fix["label"], channel=route)
        elif route == DIGEST:
            self.notifier.incident_closed(inc, channel=DIGEST)  # its open was logged too
        else:
            self.notifier.blip(inc, channel=MUTE if route == MUTE else DIGEST)

    def _recent_action_annotation(self, incident_id: int) -> str:
        act = self.db.query_one(
            "SELECT * FROM actions WHERE incident_id=? AND executed IS NOT NULL "
            "ORDER BY executed DESC LIMIT 1", (incident_id,),
        )
        if act and time.time() - (act["executed"] or 0) < 3600:
            return f" (after fix: {act['label']})"
        return ""

    # -- background loops --------------------------------------------------------

    async def start(self) -> None:
        for col in self.collectors.values():
            self._tasks.append(asyncio.create_task(self._loop_collector(col)))
        self._tasks.append(asyncio.create_task(self._loop_sweeper()))
        self._tasks.append(asyncio.create_task(self._loop_predictions()))
        self._tasks.append(asyncio.create_task(self._loop_prune()))
        self._tasks.append(asyncio.create_task(self.notifier.run_queue()))
        if self.cfg.server.heartbeat_url:
            self._tasks.append(asyncio.create_task(self._loop_heartbeat()))
        if self.cfg.ntfy.startup_message:
            # Worth a push after an install or upgrade; a plain restart is not.
            from . import __version__
            changed = self.db.kv_get("started_version") != __version__
            self.notifier.startup(channel=PUSH if changed else DIGEST)
            self.db.kv_set("started_version", __version__)
        log.info("engine started with collectors: %s", ", ".join(self.collectors) or "none")

    async def stop(self) -> None:
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        if self.analyst:
            await self.analyst.aclose()

    async def _loop_collector(self, col) -> None:
        key = f"watchdog.collector.{col.id}"
        await asyncio.sleep(random.uniform(0.5, 3.0))
        while True:
            started = time.time()
            try:
                out = await asyncio.wait_for(col.collect(), timeout=90)
                await self.process_output(col.id, out)
                await self._apply_check(
                    CheckResult(key, OK, "collector healthy", severity="warn",
                                meta={"name": f"Collector {col.id}"}),
                    time.time(),
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 — surface as its own check
                log.exception("collector %s failed", col.id)
                await self._apply_check(
                    CheckResult(
                        key, FAIL, f"{type(exc).__name__}: {exc}", severity="warn",
                        meta={"name": f"Collector {col.id}"},
                    ),
                    time.time(),
                )
            elapsed = time.time() - started
            await asyncio.sleep(max(5.0, col.interval - elapsed) * random.uniform(0.95, 1.05))

    async def _loop_sweeper(self) -> None:
        while True:
            try:
                now = time.time()
                self._remind_open_incidents(now)
                self._wake_snoozed(now)
                self._expire_actions(now)
                await self._verify_actions(now)
                await self.remediator.revert_orphans()
                await self.remediator.maintain_failover()
                self._drop_stale_checks(now)
                self._maybe_digest(now)
            except Exception:  # noqa: BLE001
                log.exception("sweeper error")
            await asyncio.sleep(60)

    def _remind_open_incidents(self, now: float) -> None:
        """Decaying reminders for critical incidents nobody has dismissed:
        one after remind_hours, one a day later, then only the digest."""
        hours = self.cfg.state.remind_hours
        if hours <= 0:
            return
        rows = self.db.query(
            "SELECT * FROM incidents WHERE closed IS NULL AND severity='critical' "
            "AND root_cause IS NULL AND last_notified > 0 AND acked IS NULL"
        )
        for inc in rows:
            if (inc["snoozed_until"] or 0) > now:
                continue
            gap = reminder_gap_hours(inc["remind_count"], hours)
            if gap is None or now - inc["last_notified"] < gap * 3600:
                continue
            if self.policy.route(inc["key"], now) != PUSH:
                continue
            final = reminder_gap_hours(inc["remind_count"] + 1, hours) is None
            self.notifier.incident_reminder(inc, now, final=final)
            self.db.execute(
                "UPDATE incidents SET last_notified=?, remind_count=remind_count+1 "
                "WHERE id=?", (now, inc["id"]),
            )

    def _wake_snoozed(self, now: float) -> None:
        """A snooze that ran out with the problem still there gets one nudge."""
        rows = self.db.query(
            "SELECT * FROM incidents WHERE closed IS NULL AND snoozed_until IS NOT NULL "
            "AND snoozed_until <= ?", (now,),
        )
        for inc in rows:
            self.db.execute(
                "UPDATE incidents SET snoozed_until=NULL WHERE id=?", (inc["id"],)
            )
            if inc["acked"] or inc["root_cause"] or inc["last_notified"] <= 0:
                continue
            if self.policy.route(inc["key"], now) != PUSH:
                continue
            self.notifier.incident_reminder(inc, now, snooze_ended=True)
            self.db.execute(
                "UPDATE incidents SET last_notified=? WHERE id=?", (now, inc["id"])
            )

    def _expire_actions(self, now: float) -> None:
        self.db.execute(
            "UPDATE actions SET status='expired' WHERE status='pending' AND expires < ?", (now,)
        )

    async def _verify_actions(self, now: float) -> None:
        rows = self.db.query(
            "SELECT * FROM actions WHERE status='succeeded' AND verify_deadline IS NOT NULL "
            "AND verify_deadline < ?", (now,),
        )
        for act in rows:
            inc = self.db.query_one(
                "SELECT * FROM incidents WHERE id=? AND closed IS NULL", (act["incident_id"],)
            )
            if not inc:
                self.db.execute(
                    "UPDATE actions SET verify_deadline=NULL WHERE id=?", (act["id"],)
                )
                continue
            repeat = self.db.query_one(
                "SELECT id FROM actions WHERE incident_id=? AND action=? "
                "AND status='unresolved'", (inc["id"], act["action"]),
            )
            self.db.execute("UPDATE actions SET status='unresolved' WHERE id=?", (act["id"],))
            channel = self.policy.incident_channel(inc, now)
            if repeat and channel == PUSH:
                channel = DIGEST  # the same fix not helping twice is not news
            self.notifier.fix_unresolved(
                inc, act, int((now - (act["executed"] or now)) / 60),
                channel=channel, announced=inc["last_notified"] > 0,
            )
            if channel == PUSH:
                self.mark_notified(inc["id"], now)
            if self.analyst:
                self.analyst.spawn(act["incident_id"], "fix_unresolved")

    # -- daily digest --------------------------------------------------------------

    def _maybe_digest(self, now: float) -> None:
        last = float(self.db.kv_get("digest_last") or 0)
        if not digest_due(now, last, self.cfg.ntfy.digest_hour):
            return
        self.db.kv_set("digest_last", str(now))
        self.send_digest(now, since=last)

    def send_digest(self, now: float | None = None, since: float = 0.0,
                    force: bool = False) -> tuple[str, str] | None:
        """Build and push the digest. Returns (title, message), or None when
        there was nothing to report (and force is off)."""
        now = now or time.time()
        since = max(since, now - 2 * 86400) if since else now - 86400
        open_inc = self.db.query(
            "SELECT * FROM incidents WHERE closed IS NULL AND root_cause IS NULL "
            "ORDER BY opened"
        )
        quiet = self.db.query(
            "SELECT * FROM notify_log WHERE channel=? AND ts>? ORDER BY ts",
            (DIGEST, since),
        )
        pushed = self.db.query_one(
            "SELECT COUNT(*) AS n FROM notify_log WHERE channel=? AND ts>?", (PUSH, since)
        )
        updates = {}
        for label, metric in (("Home Assistant", "ha.updates_available"),
                              ("UniFi firmware", "unifi.devices_upgradable")):
            latest = self.db.query_one(
                "SELECT value FROM samples WHERE metric=? AND ts>? ORDER BY ts DESC LIMIT 1",
                (metric, now - 86400),
            )
            if latest:
                updates[label] = latest["value"]
        built = build_digest(
            now, open_inc, quiet, self.policy.rules(now),
            self.policy.maintenance_until(now), updates,
            pushed["n"] if pushed else 0, force=force,
        )
        if built:
            self.notifier.digest(*built)
        return built

    def _drop_stale_checks(self, now: float) -> None:
        # Checks not reported for a while (renamed/removed container, disabled
        # device) get their incidents closed and rows removed.
        cutoff = now - max(self.cfg.poll.medium, self.cfg.poll.fast) * 10 - 600
        rows = self.db.query("SELECT * FROM check_states WHERE last_seen < ?", (cutoff,))
        for row in rows:
            if row["incident_id"]:
                self.close_incident(row["incident_id"])
            self.db.execute("DELETE FROM check_states WHERE key=?", (row["key"],))
            log.info("dropped stale check %s", row["key"])

    async def _loop_predictions(self) -> None:
        from . import predict
        await asyncio.sleep(120)
        while True:
            try:
                await predict.run(self)
            except Exception:  # noqa: BLE001
                log.exception("prediction error")
            await asyncio.sleep(self.cfg.poll.slow)

    async def _loop_prune(self) -> None:
        while True:
            try:
                self.db.prune(self.cfg.server.retention_days)
            except Exception:  # noqa: BLE001
                log.exception("prune error")
            await asyncio.sleep(86400)

    async def _loop_heartbeat(self) -> None:
        async with httpx.AsyncClient(timeout=10) as client:
            while True:
                try:
                    await client.get(self.cfg.server.heartbeat_url)
                except Exception as exc:  # noqa: BLE001
                    log.debug("heartbeat ping failed: %s", exc)
                await asyncio.sleep(60)
