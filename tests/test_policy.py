"""Notification policy: routing rules, reminder decay, digest timing."""
import time

import pytest

from netwatch.config import Config
from netwatch.db import Database
from netwatch.digest import build_digest
from netwatch.policy import (
    DIGEST, MUTE, PUSH, Policy, digest_due, pattern_matches, quieter,
    reminder_gap_hours, route_for, streak_step,
)


@pytest.fixture
def policy(tmp_path):
    db = Database(tmp_path / "p.db")
    yield db, Policy(db, Config())
    db.close()


def test_pattern_matches_exact_prefix_and_glob():
    assert pattern_matches("docker.container.plex", "docker.container.plex")
    assert pattern_matches("docker", "docker.container.plex")          # namespace prefix
    assert pattern_matches("truenas.alerts", "truenas.alerts.new.abc")
    assert pattern_matches("unifi.device.*", "unifi.device.garage-ap")  # glob
    assert not pattern_matches("docker.container.pl", "docker.container.plex")
    assert not pattern_matches("", "anything")


def test_route_for_mute_beats_digest_and_expired_rules_are_ignored():
    now = 1000.0
    rules = [
        {"pattern": "docker", "mode": DIGEST, "until": None},
        {"pattern": "docker.container.plex", "mode": MUTE, "until": now + 60},
        {"pattern": "wan", "mode": MUTE, "until": now - 1},  # expired
    ]
    assert route_for("docker.container.plex", rules, now) == MUTE
    assert route_for("docker.container.sonarr", rules, now) == DIGEST
    assert route_for("wan.ping", rules, now) == PUSH
    assert route_for("ha.api", rules, now) == PUSH


def test_quieter():
    assert quieter(PUSH, DIGEST) == DIGEST
    assert quieter(MUTE, DIGEST) == MUTE
    assert quieter(PUSH, PUSH) == PUSH


def test_reminders_decay_then_stop():
    assert reminder_gap_hours(0, 6) == 6
    assert reminder_gap_hours(1, 6) == 24
    assert reminder_gap_hours(2, 6) is None      # the digest takes over
    assert reminder_gap_hours(0, 0) is None      # reminders off


def test_streak_step_counts_consecutive_runs():
    s = 0
    s = streak_step(s, True)
    s = streak_step(s, True)
    assert s == 2
    s = streak_step(s, False)
    assert s == -1
    s = streak_step(streak_step(s, False), False)
    assert s == -3
    assert streak_step(s, True) == 1


def test_digest_due_once_per_day_after_the_hour():
    lt = time.localtime()
    eight = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 8, 0, 0, 0, 0, -1))
    assert not digest_due(eight - 60, 0, 8)                 # before the hour
    assert digest_due(eight + 60, 0, 8)                     # first run of the day
    assert not digest_due(eight + 3600, eight + 60, 8)      # already sent today
    assert digest_due(eight + 86400 + 60, eight + 60, 8)    # next day
    assert not digest_due(eight + 60, 0, -1)                # disabled


def test_rules_crud_and_replacement(policy):
    db, pol = policy
    rule = pol.add_rule("docker.container.plex", MUTE, hours=1, note="noisy")
    assert rule["until"] is not None
    # same pattern+mode again replaces (no duplicates), here making it permanent
    pol.add_rule("docker.container.plex", MUTE)
    rules = pol.rules()
    assert len(rules) == 1 and rules[0]["until"] is None
    assert pol.route("docker.container.plex") == MUTE
    assert pol.remove_rule(rules[0]["id"])
    assert pol.route("docker.container.plex") == PUSH
    with pytest.raises(ValueError):
        pol.add_rule("x", "loud")
    with pytest.raises(ValueError):
        pol.add_rule("  ", MUTE)


def test_maintenance_mutes_everything_until_it_ends(policy):
    db, pol = policy
    assert pol.route("wan.ping") == PUSH
    pol.set_maintenance(2)
    assert pol.maintenance_until() > time.time()
    assert pol.route("wan.ping") == MUTE
    pol.clear_maintenance()
    assert pol.route("wan.ping") == PUSH


def test_incident_channel_respects_ack_and_snooze(policy):
    db, pol = policy
    now = time.time()
    inc = {"key": "ha.api", "acked": None, "snoozed_until": None}
    assert pol.incident_channel(inc, now) == PUSH
    assert pol.incident_channel(dict(inc, acked=now), now) == DIGEST
    assert pol.incident_channel(dict(inc, snoozed_until=now + 60), now) == DIGEST
    assert pol.incident_channel(dict(inc, snoozed_until=now - 60), now) == PUSH
    pol.add_rule("ha", MUTE)
    assert pol.incident_channel(inc, now) == MUTE


def test_digest_skipped_when_nothing_to_say():
    assert build_digest(time.time(), [], []) is None
    title, message = build_digest(time.time(), [], [], force=True)
    assert "all quiet" in title and "All quiet" in message


def test_digest_lists_open_and_collapses_repeats():
    now = time.time()
    open_inc = [{"title": "Pool tank degraded", "opened": now - 7200, "acked": now,
                 "snoozed_until": None, "kind": "availability"}]
    quiet = [{"title": "Brief drop: Container plex"}] * 4 + [
        {"title": "Fix applied: Restart container sonarr"}]
    title, message = build_digest(
        now, open_inc, quiet,
        rules=[{"pattern": "docker.container.plex", "mode": "mute", "until": None}],
        updates={"Home Assistant": 3, "UniFi firmware": 0}, pushed=2,
    )
    assert title == "Daily digest: 1 open, 5 handled quietly"
    assert "Pool tank degraded — 2.0h (acknowledged)" in message
    assert "Brief drop: Container plex ×4" in message
    assert "docker.container.plex (muted, until removed)" in message
    assert "Updates waiting: 3 Home Assistant." in message
    assert "2 alerts pushed" in message
