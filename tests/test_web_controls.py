"""Dismissal endpoints: acknowledge, snooze, mute, rules, maintenance, digest."""
import time

import pytest
from fastapi.testclient import TestClient

from netwatch.collectors.truenas import TruenasCollector
from netwatch.config import Config
from netwatch.db import Database
from netwatch.engine import Engine
from netwatch.models import CollectorOutput
from netwatch.notify import Notifier
from netwatch.remediate import Remediator
from netwatch.web import create_app


@pytest.fixture
def web(tmp_path):
    db = Database(tmp_path / "w.db")
    cfg = Config()
    cfg.ntfy.topic = "t"
    notifier = Notifier(db, cfg)
    engine = Engine(db, cfg, notifier, Remediator(db, cfg, {}, notifier), {})
    inc_id = engine.open_incident("wan.ping", "availability", "critical",
                                  "Internet DOWN", "100% loss")
    inc = db.query_one("SELECT * FROM incidents WHERE id=?", (inc_id,))
    # no context manager: the engine's background loops are not started
    yield TestClient(create_app(engine)), engine, db, inc
    db.close()


def url(inc, verb, extra=""):
    return f"/api/incidents/{inc['id']}/{verb}?token={inc['token']}{extra}"


def test_token_is_required(web):
    client, engine, db, inc = web
    assert client.post(f"/api/incidents/{inc['id']}/ack?token=nope").status_code == 403
    assert client.post(f"/api/incidents/999/ack?token={inc['token']}").status_code == 403
    assert db.query_one("SELECT acked FROM incidents")["acked"] is None


def test_ack_and_undo(web):
    client, engine, db, inc = web
    assert client.post(url(inc, "ack")).json()["ok"]
    assert db.query_one("SELECT acked FROM incidents")["acked"] is not None
    assert client.post(url(inc, "unack")).json()["ok"]
    assert db.query_one("SELECT acked FROM incidents")["acked"] is None


def test_snooze_sets_deadline_and_validates_hours(web):
    client, engine, db, inc = web
    r = client.post(url(inc, "snooze", "&hours=8"))
    assert r.status_code == 200
    until = db.query_one("SELECT snoozed_until FROM incidents")["snoozed_until"]
    assert 7.9 * 3600 < until - time.time() < 8.1 * 3600
    assert client.post(url(inc, "snooze", "&hours=0")).status_code == 422
    assert client.post(url(inc, "snooze", "&hours=9999")).status_code == 422


def test_mute_button_creates_a_rule_for_the_check(web):
    client, engine, db, inc = web
    assert client.post(url(inc, "mute", "&hours=168")).json()["ok"]
    assert engine.policy.route("wan.ping") == "mute"
    rule = engine.policy.rules()[0]
    assert rule["pattern"] == "wan.ping" and rule["until"] is not None
    assert client.post(url(inc, "mute", "&hours=0&mode=digest")).json()["ok"]
    assert client.post(url(inc, "mute", "&mode=loud")).status_code == 400


def test_rules_and_maintenance_endpoints(web):
    client, engine, db, inc = web
    r = client.post("/api/rules", json={"pattern": "docker.container.plex",
                                        "mode": "digest", "hours": None})
    rule_id = r.json()["rule"]["id"]
    assert engine.policy.route("docker.container.plex") == "digest"
    assert client.post("/api/rules", json={"pattern": "", "mode": "mute"}).status_code == 400
    assert client.delete(f"/api/rules/{rule_id}").json()["ok"]
    assert engine.policy.route("docker.container.plex") == "push"

    assert client.post("/api/maintenance?hours=2").json()["ok"]
    overview = client.get("/api/overview").json()
    assert overview["app"]["maintenance_until"] > time.time()
    assert overview["incidents"]["open"][0]["route"] == "mute"
    assert client.delete("/api/maintenance").json()["ok"]
    assert client.get("/api/overview").json()["app"]["maintenance_until"] == 0


def test_dashboard_controls_respect_basic_auth(web):
    client, engine, db, inc = web
    engine.cfg.server.password = "s3cret"
    assert client.post("/api/maintenance?hours=1").status_code == 401
    assert client.post("/api/rules", json={"pattern": "x"}).status_code == 401
    assert client.post("/api/maintenance?hours=1", auth=("admin", "s3cret")).status_code == 200
    # notification buttons carry their own token, so they work from a phone
    assert client.post(url(inc, "ack")).status_code == 200


def test_send_digest_now(web):
    client, engine, db, inc = web
    body = client.post("/api/digest").json()
    assert body["title"] == "Daily digest: 1 open"
    assert "Internet DOWN" in body["message"]


def test_truenas_alert_is_not_announced_twice(tmp_path):
    """The alerts incident announces what is there when it opens; only an
    alert arriving later gets its own push."""
    db = Database(tmp_path / "tn.db")
    col = TruenasCollector(Config(), db)
    first = {"uuid": "a1", "level": "CRITICAL", "formatted": "Pool tank degraded"}
    out = CollectorOutput()
    col._process_alerts(out, [first])
    assert out.events == []                      # the incident will tell it
    db.execute(
        "INSERT INTO incidents (key, severity, title, opened) VALUES (?,?,?,?)",
        ("truenas.alerts", "critical", "TrueNAS alerts DOWN", time.time()),
    )
    out = CollectorOutput()
    col._process_alerts(out, [first, {"uuid": "b2", "level": "WARNING",
                                      "formatted": "Scrub found errors"}])
    assert [e.key for e in out.events] == ["truenas.alerts.new.b2"]
    db.close()
