"""ntfy notifications with a persistent retry queue.

Alerts are queued in SQLite and flushed with backoff, so notifications about a
WAN outage are delivered once connectivity returns (or immediately if you
self-host ntfy on the LAN).

Every message goes out on a channel (see policy.py): push is sent now, digest
is only recorded for the daily digest, mute is dropped. Incident alerts carry
buttons to acknowledge, snooze or mute from the notification itself, plus
approve/deny when a remediation needs sign-off.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time

import httpx

from .config import Config
from .db import Database
from .policy import DIGEST, MUTE, PUSH

log = logging.getLogger("netwatch.notify")


def human_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 90:
        return f"{seconds}s"
    if seconds < 5400:
        return f"{seconds // 60}m"
    if seconds < 172800:
        return f"{seconds / 3600:.1f}h"
    return f"{seconds / 86400:.1f}d"


def subject(inc: dict) -> str:
    """Incident title without its state suffix: "Container plex DOWN" -> "Container plex"."""
    title = inc.get("title") or inc.get("key") or "?"
    for suffix in (" DOWN", " degraded"):
        if title.endswith(suffix):
            return title[: -len(suffix)]
    return title


class Notifier:
    def __init__(self, db: Database, cfg: Config):
        self.db = db
        self.cfg = cfg
        self.ntfy = cfg.ntfy
        headers = {}
        if self.ntfy.token:
            headers["Authorization"] = f"Bearer {self.ntfy.token}"
        auth = (
            (self.ntfy.username, self.ntfy.password)
            if self.ntfy.username and not self.ntfy.token else None
        )
        self._http = httpx.AsyncClient(timeout=15, headers=headers, auth=auth)

    @property
    def enabled(self) -> bool:
        return self.ntfy.enabled and bool(self.ntfy.topic)

    def _dashboard_url(self) -> str:
        return self.cfg.server.public_url.rstrip("/") if self.cfg.server.public_url else ""

    def prio(self, severity: str) -> int:
        """ntfy priority for a severity. Warnings are silent by default."""
        if severity == "critical":
            return min(5, max(1, int(self.ntfy.priority_critical)))
        if severity == "warn":
            return min(5, max(1, int(self.ntfy.priority_warn)))
        return 3

    # -- payload builders ----------------------------------------------------------

    def raw(self, title: str, message: str, priority: int = 3,
            tags: list[str] | None = None, actions: list[dict] | None = None,
            channel: str = PUSH, incident_id: int | None = None) -> None:
        """Send (push), record for the daily digest (digest), or drop (mute)."""
        if channel == MUTE:
            return
        self.db.execute(
            "INSERT INTO notify_log (ts, channel, title, message, priority, incident_id)"
            " VALUES (?,?,?,?,?,?)",
            (time.time(), channel, title, message[:1000], priority, incident_id),
        )
        if channel != PUSH:
            log.info("quiet (%s): %s", channel, title)
            return
        payload = {
            "topic": self.ntfy.topic,
            "title": title,
            "message": message[:3500],
            "priority": priority,
            "tags": tags or [],
        }
        if self._dashboard_url():
            payload["click"] = self._dashboard_url()
        if actions:
            payload["actions"] = actions[:3]  # ntfy allows at most three
        self._enqueue(payload)

    def _approval_actions(self, action_row: dict) -> tuple[list[dict], str]:
        base = self._dashboard_url()
        ttl_min = int(max(0, (action_row.get("expires") or 0) - time.time()) / 60)
        if not base:
            return [], (f"\n\nApprove/deny from the dashboard (Approvals panel) "
                        f"within {ttl_min} min.")
        token = action_row["token"]
        aid = action_row["id"]
        return [
            {"action": "http", "label": "✅ Approve fix",
             "url": f"{base}/api/actions/{aid}/approve?token={token}",
             "method": "POST", "clear": True},
            {"action": "http", "label": "❌ Deny",
             "url": f"{base}/api/actions/{aid}/deny?token={token}",
             "method": "POST", "clear": True},
        ], (f"\n\nProposed fix: {action_row['label']} (buttons valid {ttl_min} min). "
            "Asked once: denying or ignoring it will not bring it back.")

    def _incident_actions(self, inc: dict | None, approval: dict | None = None
                          ) -> tuple[list[dict], str]:
        """Buttons that let an alert be dismissed from the notification itself."""
        actions: list[dict] = []
        note = ""
        if approval:
            actions, note = self._approval_actions(approval)
        base = self._dashboard_url()
        if not inc or not base or not inc.get("token") or not inc.get("id"):
            return actions, note

        def button(label: str, verb: str, query: str = "") -> dict:
            return {
                "action": "http", "label": label, "method": "POST", "clear": True,
                "url": f"{base}/api/incidents/{inc['id']}/{verb}"
                       f"?token={inc['token']}{query}",
            }

        actions.append(button("👍 Got it", "ack"))
        if not approval:
            actions.append(button("💤 Snooze 8h", "snooze", "&hours=8"))
            actions.append(button("🔕 Mute 7d", "mute", "&hours=168"))
        return actions[:3], note

    # -- incident lifecycle ----------------------------------------------------------

    def incident_opened(self, inc: dict, result=None, fix_note: str = "",
                        approval: dict | None = None, channel: str = PUSH,
                        note: str = "") -> None:
        sev = inc["severity"]
        tags = ["rotating_light"] if sev == "critical" else ["warning"]
        if inc.get("kind") == "prediction":
            tags = ["crystal_ball"]
        message = inc["detail"] or inc["title"]
        if note:
            message += f"\n\n{note}"
        if fix_note:
            message += f"\n\n{fix_note}"
        actions, approval_note = self._incident_actions(inc, approval)
        message += approval_note
        self.raw(inc["title"], message, self.prio(sev), tags, actions,
                 channel=channel, incident_id=inc.get("id"))

    def fix_offer(self, inc: dict, approval: dict, channel: str = PUSH) -> None:
        """A fix became available for an incident the user already knows about."""
        actions, note = self._incident_actions(inc, approval)
        self.raw(f"Fix available: {subject(inc)}", (inc["detail"] or inc["title"]) + note,
                 max(3, self.prio(inc["severity"])), ["wrench"], actions,
                 channel=channel, incident_id=inc.get("id"))

    def incident_closed(self, inc: dict, annotation: str = "", channel: str = PUSH,
                        low: bool = False) -> None:
        if not self.ntfy.notify_recoveries:
            return
        duration = human_duration((inc.get("closed") or time.time()) - inc["opened"])
        loud = inc.get("severity") == "critical" and not low
        self.raw(
            f"Resolved: {inc['title']}",
            f"Recovered after {duration}{annotation}.",
            priority=3 if loud else 2, tags=["white_check_mark"],
            channel=channel, incident_id=inc.get("id"),
        )

    def self_healed(self, inc: dict, fix_label: str, channel: str = PUSH) -> None:
        """The whole story in one quiet message: broke, fixed itself, fine again."""
        duration = human_duration((inc.get("closed") or time.time()) - inc["opened"])
        self.raw(
            f"Self-healed: {subject(inc)}",
            f"{inc['detail'] or inc['title']}\n\nFixed automatically "
            f"(“{fix_label}”) — healthy again after {duration}. Nothing to do.",
            priority=2, tags=["adhesive_bandage"],
            channel=channel, incident_id=inc.get("id"),
        )

    def blip(self, inc: dict, channel: str = DIGEST) -> None:
        """A drop that recovered before it was worth an alert."""
        duration = human_duration((inc.get("closed") or time.time()) - inc["opened"])
        self.raw(
            f"Brief drop: {subject(inc)}",
            f"{inc['detail'] or inc['title']} — recovered on its own after {duration}.",
            priority=1, tags=["zzz"], channel=channel, incident_id=inc.get("id"),
        )

    def incident_escalated(self, inc: dict, message: str, channel: str = PUSH) -> None:
        actions, _ = self._incident_actions(inc)
        self.raw(f"Escalated: {subject(inc)}", message, self.prio("critical"),
                 ["rotating_light"], actions, channel=channel, incident_id=inc.get("id"))

    def incident_reminder(self, inc: dict, now: float, final: bool = False,
                          snooze_ended: bool = False, channel: str = PUSH) -> None:
        message = f"{inc['detail']}\n\nOpen for {human_duration(now - inc['opened'])}."
        if snooze_ended:
            message += " Your snooze ended."
        if final:
            message += ("\nLast reminder — it stays in the daily digest until "
                        "it is resolved.")
        actions, _ = self._incident_actions(inc)
        self.raw(f"Still open: {inc['title']}", message,
                 priority=min(3, self.prio(inc["severity"])),
                 tags=["hourglass_flowing_sand"], actions=actions,
                 channel=channel, incident_id=inc.get("id"))

    def unstable(self, key: str, name: str, message: str, inc: dict | None = None,
                 channel: str = PUSH) -> None:
        """One heads-up per day that a check keeps bouncing."""
        self.event(f"unstable.{key}", f"{name} is unstable", message, severity="warn",
                   dedup_minutes=1440, channel=channel,
                   actions=self._incident_actions(inc)[0] or None, priority=3,
                   tags=["repeat"])

    # -- remediation results -----------------------------------------------------------

    def action_result(self, act: dict, ok: bool, detail: str, channel: str = PUSH) -> None:
        if ok:
            self.raw(f"Fix applied: {act['label']}",
                     f"{detail}\nWatching to confirm it resolves the issue.",
                     priority=3, tags=["wrench"], channel=channel,
                     incident_id=act.get("incident_id"))
        else:
            self.fix_failed(None, act, detail, channel=channel)

    def fix_failed(self, inc: dict | None, act: dict, detail: str,
                   channel: str = PUSH, announced: bool = True) -> None:
        if inc and not announced:
            # The open alert was being held while the fix ran: tell it in one go.
            title = f"{inc['title']} — auto-fix failed"
            message = (f"{inc['detail'] or inc['title']}\n\n"
                       f"Tried “{act['label']}” but it failed: {detail}")
        else:
            title = f"Fix FAILED: {act['label']}"
            message = detail
        prio = max(3, self.prio(inc["severity"])) if inc else 4
        self.raw(title, message, prio, ["x"], self._incident_actions(inc)[0] or None,
                 channel=channel, incident_id=act.get("incident_id"))

    def fix_unresolved(self, inc: dict, act: dict, minutes: int,
                       channel: str = PUSH, announced: bool = True) -> None:
        if announced:
            title = f"Fix did not resolve: {inc['title']}"
        else:
            title = f"{inc['title']} — auto-fix didn't help"
        message = (f"{inc['detail'] or inc['title']}\n\n“{act['label']}” ran {minutes} "
                   "min ago but the problem is still there. Manual attention needed.")
        self.raw(title, message, max(3, self.prio(inc["severity"])), ["x"],
                 self._incident_actions(inc)[0] or None, channel=channel,
                 incident_id=inc.get("id"))

    # -- one-off events ------------------------------------------------------------------

    def event(self, key: str, title: str, message: str, severity: str = "info",
              dedup_minutes: int = 1440, channel: str = PUSH,
              actions: list[dict] | None = None, priority: int | None = None,
              tags: list[str] | None = None) -> None:
        """Deduplicated one-off. Informational events only ever reach the digest."""
        if channel == MUTE:
            return
        kv_key = f"ev_sent:{key}"
        last = float(self.db.kv_get(kv_key) or 0)
        if time.time() - last < dedup_minutes * 60:
            return
        self.db.kv_set(kv_key, str(time.time()))
        if severity == "info":
            channel = DIGEST
        if tags is None:
            tags = {"critical": ["rotating_light"], "warn": ["warning"]}.get(
                severity, ["information_source"])
        self.raw(title, message, priority or self.prio(severity), tags, actions,
                 channel=channel)

    def startup(self, channel: str = PUSH) -> None:
        from . import __version__
        msg = "Network Watchdog is online and monitoring."
        if self._dashboard_url():
            msg += f"\nDashboard: {self._dashboard_url()}"
        self.raw(f"Watchdog online (v{__version__})", msg, priority=2, tags=["dog"],
                 channel=channel)

    def digest(self, title: str, message: str) -> None:
        self.raw(title, message, priority=2, tags=["newspaper"])

    # -- queue ------------------------------------------------------------------------

    def _enqueue(self, payload: dict) -> None:
        if not self.enabled:
            log.info("NOTIFY (ntfy disabled): %s — %s", payload["title"], payload["message"])
            return
        self.db.execute(
            "INSERT INTO notify_queue (created, payload, attempts, next_attempt) VALUES (?,?,0,0)",
            (time.time(), json.dumps(payload)),
        )

    async def _post(self, payload: dict) -> None:
        r = await self._http.post(self.ntfy.server.rstrip("/"), json=payload)
        r.raise_for_status()

    async def run_queue(self) -> None:
        max_age = self.ntfy.max_queue_age_hours * 3600
        while True:
            try:
                now = time.time()
                rows = self.db.query(
                    "SELECT * FROM notify_queue WHERE next_attempt <= ? ORDER BY id LIMIT 10",
                    (now,),
                )
                for row in rows:
                    if now - row["created"] > max_age:
                        log.warning("dropping stale notification id=%s", row["id"])
                        self.db.execute("DELETE FROM notify_queue WHERE id=?", (row["id"],))
                        continue
                    try:
                        await self._post(json.loads(row["payload"]))
                        self.db.execute("DELETE FROM notify_queue WHERE id=?", (row["id"],))
                    except Exception as exc:  # noqa: BLE001
                        attempts = row["attempts"] + 1
                        delay = min(30 * 2 ** attempts, 900)
                        log.warning("ntfy delivery failed (attempt %d): %s", attempts, exc)
                        self.db.execute(
                            "UPDATE notify_queue SET attempts=?, next_attempt=? WHERE id=?",
                            (attempts, now + delay, row["id"]),
                        )
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                log.exception("notify queue error")
            await asyncio.sleep(10)

    async def aclose(self) -> None:
        await self._http.aclose()
