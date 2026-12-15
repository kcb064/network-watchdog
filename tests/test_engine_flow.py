"""End-to-end alerting behaviour: what actually reaches the phone.

Drives the engine with check results (no network, temp SQLite, the real
Notifier) and asserts on the notification log: channel "push" is what the
user sees, "digest" is what was deliberately kept quiet.
"""
import asyncio
import time

import pytest

from netwatch import predict
from netwatch.config import Config
from netwatch.db import Database
from netwatch.engine import Engine
from netwatch.models import FAIL, OK, CheckResult
from netwatch.notify import Notifier
from netwatch.remediate import Remediator


class FakeDocker:
    def __init__(self):
        self.restarted = []
        self.fail = False

    async def restart_container(self, cid):
        if self.fail:
            raise RuntimeError("docker said no")
        self.restarted.append(cid)
        return "restarted"

    async def restart_by_name(self, name):
        return await self.restart_container(name)


@pytest.fixture
def rig(tmp_path):
    db = Database(tmp_path / "e.db")
    cfg = Config()
    cfg.ntfy.topic = "t"
    cfg.server.public_url = "http://nas:8787"
    docker = FakeDocker()
    notifier = Notifier(db, cfg)
    rem = Remediator(db, cfg, {"docker": docker}, notifier)
    engine = Engine(db, cfg, notifier, rem, {})
    yield engine, db, docker
    db.close()


def feed(engine, check, times=1):
    for _ in range(times):
        asyncio.run(engine._apply_check(check, time.time()))


def pushes(db):
    return [r["title"] for r in
            db.query("SELECT title FROM notify_log WHERE channel='push' ORDER BY id")]


def quiet(db):
    return [r["title"] for r in
            db.query("SELECT title FROM notify_log WHERE channel='digest' ORDER BY id")]


def open_inc(db, key):
    return db.query_one("SELECT * FROM incidents WHERE key=? AND closed IS NULL", (key,))


def crash(name="plex", status=FAIL):
    meta = {"name": f"Container {name}"}
    if status == FAIL:
        meta["remediation"] = {"kind": "restart_container", "id": "abc", "name": name}
    return CheckResult(f"docker.container.{name}", status,
                       "crashed (exit 1)" if status == FAIL else "Up 5 seconds",
                       severity="warn", meta=meta)


def wan(status=FAIL):
    return CheckResult("wan.ping", status, "100% packet loss" if status == FAIL else "12 ms",
                       severity="critical", meta={"name": "Internet"})


def ha(status=FAIL):
    meta = {"name": "Home Assistant"}
    if status == FAIL:
        meta["remediation"] = {"kind": "ha_restart", "name": "homeassistant"}
    return CheckResult("ha.api", status, "unreachable" if status == FAIL else "API up",
                       meta=meta)


# -- one incident, one message ------------------------------------------------------

def test_self_heal_is_one_quiet_message(rig):
    """Crash -> auto-restart -> healthy used to be DOWN + Fix applied + an
    approval request + Resolved. Now: a single low-priority note."""
    engine, db, docker = rig
    feed(engine, crash(), 3)
    assert docker.restarted == ["abc"]
    assert pushes(db) == []                      # alert held while the fix runs
    feed(engine, crash(status=OK), 2)
    assert pushes(db) == ["Self-healed: Container plex"]
    assert db.query_one("SELECT priority FROM notify_log WHERE channel='push'")[
        "priority"] == 2


def test_failed_auto_fix_is_one_alert_that_says_so(rig):
    engine, db, docker = rig
    docker.fail = True
    feed(engine, crash(), 5)
    assert pushes(db) == ["Container plex DOWN — auto-fix failed"]
    feed(engine, crash(status=OK), 2)
    assert pushes(db)[-1] == "Resolved: Container plex DOWN"
    assert len(pushes(db)) == 2


def test_fix_that_does_not_help_is_one_alert(rig):
    engine, db, docker = rig
    feed(engine, crash(), 3)
    db.execute("UPDATE actions SET verify_deadline=?", (time.time() - 1,))
    asyncio.run(engine._verify_actions(time.time()))
    assert pushes(db) == ["Container plex DOWN — auto-fix didn't help"]
    feed(engine, crash(), 5)                     # keeps failing: nothing more
    assert len(pushes(db)) == 1
    assert docker.restarted == ["abc"]           # and no blind repeat of the fix


def test_critical_alerts_immediately(rig):
    engine, db, docker = rig
    feed(engine, wan(), 3)
    assert pushes(db) == ["Internet DOWN"]
    feed(engine, wan(), 10)
    assert pushes(db) == ["Internet DOWN"]
    feed(engine, wan(OK), 2)
    assert pushes(db) == ["Internet DOWN", "Resolved: Internet DOWN"]


# -- dismissal ----------------------------------------------------------------------

def test_denied_fix_never_comes_back(rig):
    engine, db, docker = rig
    feed(engine, ha(), 3)
    assert pushes(db) == ["Home Assistant DOWN"]
    act = db.query_one("SELECT * FROM actions")
    asyncio.run(engine.remediator.deny(act["id"], act["token"]))
    feed(engine, ha(), 20)
    assert pushes(db) == ["Home Assistant DOWN"]
    assert len(db.query("SELECT * FROM actions")) == 1


def test_ignored_approval_is_not_re_requested(rig):
    engine, db, docker = rig
    feed(engine, ha(), 3)
    db.execute("UPDATE actions SET expires=?", (time.time() - 1,))
    engine._expire_actions(time.time())
    feed(engine, ha(), 20)
    assert pushes(db) == ["Home Assistant DOWN"]


def test_reminders_decay_and_ack_stops_them(rig):
    engine, db, docker = rig
    feed(engine, wan(), 3)
    inc = open_inc(db, "wan.ping")

    def age(hours):
        db.execute("UPDATE incidents SET last_notified=? WHERE id=?",
                   (time.time() - hours * 3600, inc["id"]))
        engine._remind_open_incidents(time.time())

    age(5)
    assert len(pushes(db)) == 1                  # not yet
    age(7)
    assert pushes(db)[-1] == "Still open: Internet DOWN"
    age(7)
    assert len(pushes(db)) == 2                  # second one waits a full day
    age(25)
    assert len(pushes(db)) == 3
    assert "Last reminder" in db.query(
        "SELECT message FROM notify_log ORDER BY id DESC LIMIT 1")[0]["message"]
    age(500)
    assert len(pushes(db)) == 3                  # then only the digest

    # a fresh incident, acknowledged: no reminders at all
    feed(engine, wan(OK), 2)
    feed(engine, wan(), 3)
    inc = open_inc(db, "wan.ping")
    engine.policy.ack(inc["id"])
    before = len(pushes(db))
    age(500)
    assert len(pushes(db)) == before


def test_snooze_silences_then_nudges_once(rig):
    engine, db, docker = rig
    feed(engine, wan(), 3)
    inc = open_inc(db, "wan.ping")
    engine.policy.snooze(inc["id"], 8)
    db.execute("UPDATE incidents SET last_notified=? WHERE id=?",
               (time.time() - 100 * 3600, inc["id"]))
    engine._remind_open_incidents(time.time())
    engine._wake_snoozed(time.time())
    assert pushes(db) == ["Internet DOWN"]       # snoozed: silent
    db.execute("UPDATE incidents SET snoozed_until=? WHERE id=?",
               (time.time() - 1, inc["id"]))
    engine._wake_snoozed(time.time())
    assert pushes(db)[-1] == "Still open: Internet DOWN"
    engine._wake_snoozed(time.time())
    assert len(pushes(db)) == 2


def test_acknowledged_incident_resolves_quietly(rig):
    engine, db, docker = rig
    feed(engine, wan(), 3)
    engine.policy.ack(open_inc(db, "wan.ping")["id"])
    feed(engine, wan(OK), 2)
    row = db.query("SELECT title, priority FROM notify_log ORDER BY id DESC LIMIT 1")[0]
    assert row == {"title": "Resolved: Internet DOWN", "priority": 2}


# -- mutes, digest routing, maintenance ---------------------------------------------

def test_muted_check_is_silent_and_hands_off(rig):
    engine, db, docker = rig
    rule = engine.policy.add_rule("docker.container.plex", "mute")
    feed(engine, crash(), 6)
    assert pushes(db) == [] and quiet(db) == []
    assert docker.restarted == []                # hands-off: no auto-restart either
    feed(engine, crash(status=OK), 2)
    assert pushes(db) == []

    # still broken when the mute is lifted -> announced then
    feed(engine, wan(), 0)
    engine.policy.add_rule("wan", "mute")
    feed(engine, wan(), 5)
    assert pushes(db) == []
    for r in engine.policy.rules():
        engine.policy.remove_rule(r["id"])
    feed(engine, wan(), 1)
    assert pushes(db) == ["Internet DOWN"]
    assert rule["id"]


def test_digest_only_check_never_pushes_but_still_self_heals(rig):
    engine, db, docker = rig
    engine.policy.add_rule("docker", "digest")
    feed(engine, crash(), 3)
    feed(engine, crash(status=OK), 2)
    assert pushes(db) == []
    assert docker.restarted == ["abc"]
    assert "Container plex DOWN" in quiet(db)
    assert "Self-healed: Container plex" in quiet(db)


def test_maintenance_pauses_alerts_and_fixes_then_reports_leftovers(rig):
    engine, db, docker = rig
    engine.policy.set_maintenance(2)
    feed(engine, crash(), 5)
    feed(engine, wan(), 5)
    assert pushes(db) == [] and docker.restarted == []
    engine.policy.clear_maintenance()
    feed(engine, wan(), 1)
    assert pushes(db) == ["Internet DOWN"]
    assert "Down for" in db.query_one(
        "SELECT message FROM notify_log WHERE channel='push'")["message"]


# -- things that keep bouncing ---------------------------------------------------------

def test_recurring_drops_roll_up_into_one_heads_up(rig):
    """A check that blips every hour used to send DOWN + Resolved each time."""
    engine, db, docker = rig
    for _ in range(2):
        feed(engine, wan(), 3)
        feed(engine, wan(OK), 2)
    assert len(pushes(db)) == 4                  # two normal down/up pairs
    for _ in range(4):                           # 3rd..6th drop of the day
        feed(engine, wan(), 3)
        feed(engine, wan(OK), 2)
    assert pushes(db)[4:] == ["Internet is unstable"]
    assert quiet(db).count("Brief drop: Internet") == 4


def test_recurring_drop_that_stays_down_still_alerts(rig):
    engine, db, docker = rig
    for _ in range(2):
        feed(engine, wan(), 3)
        feed(engine, wan(OK), 2)
    feed(engine, wan(), 3)
    inc = open_inc(db, "wan.ping")
    assert inc["hold_until"] > time.time() and inc["last_notified"] == 0
    db.execute("UPDATE incidents SET hold_until=? WHERE id=?", (time.time() - 1, inc["id"]))
    feed(engine, wan(), 1)
    assert pushes(db)[-1] == "Internet DOWN"
    feed(engine, wan(OK), 2)
    assert pushes(db)[-1] == "Resolved: Internet DOWN"


# -- predictions ---------------------------------------------------------------------

def test_prediction_needs_consecutive_runs_to_open_and_close(rig):
    """A trend hovering at its threshold used to open and resolve hourly."""
    engine, db, docker = rig
    key = "predict.wan.latency"

    def run(active):
        predict._manage(engine, key, active, "Internet latency degrading", "detail")

    for active in (True, False, True, False, True, False):   # hovering
        run(active)
    assert pushes(db) == [] and open_inc(db, key) is None
    run(True)
    run(True)
    assert pushes(db) == ["Internet latency degrading"]
    run(False)
    run(True)                                    # one clean run does not close it
    run(False)
    run(False)
    assert open_inc(db, key) is not None
    run(False)
    assert open_inc(db, key) is None
    assert pushes(db)[-1] == "Resolved: Internet latency degrading"

    # back again within the re-alert window: digest, not another push
    run(True)
    run(True)
    assert open_inc(db, key) is not None
    assert len(pushes(db)) == 2
    assert quiet(db)[-1] == "Internet latency degrading"


def test_memleak_open_and_restart_offer_are_one_message(rig):
    engine, db, docker = rig
    key = "predict.memleak.plex"
    for _ in range(2):
        opened = predict._manage(engine, key, True, "Possible memory leak: plex",
                                 "climbing", metric_value=3.0, announce=False)
        asyncio.run(predict._offer_leak_restart(engine, "plex", key, opened))
    assert pushes(db) == ["Possible memory leak: plex"]
    assert len(db.query("SELECT * FROM actions WHERE status='pending'")) == 1
    for _ in range(5):                           # later runs: no repeat offer
        opened = predict._manage(engine, key, True, "Possible memory leak: plex",
                                 "climbing", metric_value=3.0, announce=False)
        asyncio.run(predict._offer_leak_restart(engine, "plex", key, opened))
    assert len(pushes(db)) == 1


# -- digest ----------------------------------------------------------------------------

def test_digest_reports_quiet_items_and_skips_when_empty(rig):
    engine, db, docker = rig
    assert engine.send_digest() is None
    assert pushes(db) == []
    engine.policy.add_rule("docker", "digest")
    feed(engine, crash(), 3)
    feed(engine, crash(status=OK), 2)
    title, message = engine.send_digest()
    assert title.startswith("Daily digest:")
    assert "Self-healed: Container plex" in message
    assert pushes(db) == [title]
