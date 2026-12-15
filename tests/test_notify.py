"""Notifier: durations, dedup, queueing, approval buttons."""
import json
import time

import pytest

from netwatch.config import Config
from netwatch.db import Database
from netwatch.notify import Notifier, human_duration


@pytest.fixture
def notifier(tmp_path):
    db = Database(tmp_path / "n.db")
    cfg = Config()
    cfg.ntfy.topic = "test-topic"
    cfg.server.public_url = "http://nas:8787"
    n = Notifier(db, cfg)
    yield db, n
    db.close()


def test_human_duration():
    assert human_duration(45) == "45s"
    assert human_duration(300) == "5m"
    assert human_duration(7200) == "2.0h"
    assert human_duration(200000) == "2.3d"


def test_enqueue_and_payload(notifier):
    db, n = notifier
    n.raw("Title", "Message", priority=5, tags=["rotating_light"])
    rows = db.query("SELECT * FROM notify_queue")
    assert len(rows) == 1
    payload = json.loads(rows[0]["payload"])
    assert payload["topic"] == "test-topic"
    assert payload["priority"] == 5
    assert payload["click"] == "http://nas:8787"


def test_disabled_does_not_queue(tmp_path):
    db = Database(tmp_path / "n2.db")
    cfg = Config()  # no topic set
    n = Notifier(db, cfg)
    n.raw("T", "M")
    assert db.query("SELECT * FROM notify_queue") == []
    db.close()


def test_event_dedup(notifier):
    db, n = notifier
    n.event("k1", "Title", "msg", severity="warn", dedup_minutes=60)
    n.event("k1", "Title", "msg", severity="warn", dedup_minutes=60)
    assert len(db.query("SELECT * FROM notify_queue")) == 1
    # different key still goes through
    n.event("k2", "Title", "msg", severity="warn")
    assert len(db.query("SELECT * FROM notify_queue")) == 2


def test_info_events_only_reach_the_digest(notifier):
    db, n = notifier
    n.event("ha.version.1", "Home Assistant updated", "2026.5 → 2026.6")
    assert db.query("SELECT * FROM notify_queue") == []
    log = db.query("SELECT channel, title FROM notify_log")
    assert log == [{"channel": "digest", "title": "Home Assistant updated"}]


def test_channels_push_digest_mute(notifier):
    db, n = notifier
    n.raw("loud", "m")
    n.raw("quiet", "m", channel="digest")
    n.raw("silent", "m", channel="mute")
    assert len(db.query("SELECT * FROM notify_queue")) == 1
    assert [r["title"] for r in db.query("SELECT title FROM notify_log ORDER BY id")] == [
        "loud", "quiet"]


def test_warnings_are_silent_criticals_are_loud(notifier):
    db, n = notifier
    base = {"id": 1, "key": "k", "kind": "availability", "detail": "d",
            "opened": time.time()}
    n.incident_opened(dict(base, severity="warn", title="W degraded"))
    n.incident_opened(dict(base, severity="critical", title="C DOWN"))
    prios = [json.loads(r["payload"])["priority"]
             for r in db.query("SELECT payload FROM notify_queue ORDER BY id")]
    assert prios == [2, 5]


def test_incident_alert_carries_dismiss_buttons(notifier):
    db, n = notifier
    inc = {"id": 7, "key": "wan.ping", "kind": "availability", "severity": "critical",
           "title": "Internet DOWN", "detail": "100% loss", "opened": time.time(),
           "token": "inc-tok"}
    n.incident_opened(inc)
    urls = [a["url"] for a in
            json.loads(db.query("SELECT * FROM notify_queue")[0]["payload"])["actions"]]
    assert urls == [
        "http://nas:8787/api/incidents/7/ack?token=inc-tok",
        "http://nas:8787/api/incidents/7/snooze?token=inc-tok&hours=8",
        "http://nas:8787/api/incidents/7/mute?token=inc-tok&hours=168",
    ]


def test_approval_alert_keeps_within_three_buttons(notifier):
    db, n = notifier
    inc = {"id": 7, "key": "ha.api", "kind": "availability", "severity": "critical",
           "title": "Home Assistant DOWN", "detail": "unreachable",
           "opened": time.time(), "token": "inc-tok"}
    act = {"id": 9, "token": "act-tok", "label": "Restart HA",
           "expires": time.time() + 3600}
    n.incident_opened(inc, approval=act)
    actions = json.loads(db.query("SELECT * FROM notify_queue")[0]["payload"])["actions"]
    assert len(actions) == 3  # ntfy's limit: approve, deny, acknowledge
    assert "/approve" in actions[0]["url"] and "/deny" in actions[1]["url"]
    assert "/ack" in actions[2]["url"]


def test_incident_opened_with_approval_buttons(notifier):
    db, n = notifier
    inc = {"id": 1, "key": "docker.container.plex", "kind": "availability",
           "severity": "warn", "title": "Container plex DOWN", "detail": "crashed",
           "opened": time.time()}
    act = {"id": 9, "token": "tok123", "label": "Restart container plex",
           "expires": time.time() + 3600}
    n.incident_opened(inc, approval=act)
    payload = json.loads(db.query("SELECT * FROM notify_queue")[0]["payload"])
    assert "actions" in payload
    urls = [a["url"] for a in payload["actions"]]
    assert any("/api/actions/9/approve?token=tok123" in u for u in urls)
    assert any("/api/actions/9/deny" in u for u in urls)


def test_incident_opened_without_public_url(tmp_path):
    db = Database(tmp_path / "n3.db")
    cfg = Config()
    cfg.ntfy.topic = "t"
    n = Notifier(db, cfg)
    inc = {"id": 1, "key": "k", "kind": "availability", "severity": "critical",
           "title": "X DOWN", "detail": "d", "opened": time.time()}
    act = {"id": 2, "token": "t", "label": "Fix it", "expires": time.time() + 60}
    n.incident_opened(inc, approval=act)
    payload = json.loads(db.query("SELECT * FROM notify_queue")[0]["payload"])
    assert "actions" not in payload
    assert "dashboard" in payload["message"].lower()
    db.close()


def test_recovery_notification_toggle(notifier):
    db, n = notifier
    n.cfg.ntfy.notify_recoveries = False
    inc = {"id": 1, "title": "X", "opened": time.time() - 100, "closed": time.time()}
    n.incident_closed(inc)
    assert db.query("SELECT * FROM notify_queue") == []
