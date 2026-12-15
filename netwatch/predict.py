"""Predictive checks: spot problems before they happen.

- Disk fill: linear trend on pool usage → "pool full in ~N days" warnings
- Memory leaks: steadily climbing container RSS projected against host RAM
- WAN latency degradation: recent latency vs. 7-day baseline (z-score)

All math is plain least-squares / mean-std — no external deps, unit-testable.
"""
from __future__ import annotations

import json
import logging
import math
import time
from collections import defaultdict

from .models import FAIL, CheckResult
from .policy import DIGEST, MUTE, PUSH, quieter, streak_step

log = logging.getLogger("netwatch.predict")

LEAK_WARN_DAYS = 7.0   # warn when a leak would exhaust host RAM within a week
HOST_RAM_CEILING = 0.9  # treat 90% of host RAM as "exhausted"


# -- pure math ------------------------------------------------------------------

def linear_fit(points: list[tuple[float, float]]) -> tuple[float, float, float]:
    """Least squares over (ts, value). Returns (slope_per_sec, intercept, r2)."""
    n = len(points)
    if n < 2:
        return 0.0, points[0][1] if points else 0.0, 0.0
    t0 = points[0][0]
    xs = [p[0] - t0 for p in points]
    ys = [p[1] for p in points]
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    if sxx == 0:
        return 0.0, my, 0.0
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    slope = sxy / sxx
    intercept = my - slope * mx
    ss_tot = sum((y - my) ** 2 for y in ys)
    if ss_tot == 0:
        return slope, intercept, 1.0
    ss_res = sum((y - (slope * x + intercept)) ** 2 for x, y in zip(xs, ys))
    return slope, intercept, max(0.0, 1 - ss_res / ss_tot)


def fill_eta_days(points: list[tuple[float, float]], capacity: float,
                  min_points: int = 12, min_span_hours: float = 24.0,
                  min_r2: float = 0.5) -> float | None:
    """Days until `capacity` is reached at the current linear growth rate."""
    if len(points) < min_points or capacity <= 0:
        return None
    span = points[-1][0] - points[0][0]
    if span < min_span_hours * 3600:
        return None
    slope, _, r2 = linear_fit(points)
    if slope <= 0 or r2 < min_r2:
        return None
    remaining = capacity - points[-1][1]
    if remaining <= 0:
        return 0.0
    return remaining / slope / 86400


def mean_std(values: list[float]) -> tuple[float, float]:
    n = len(values)
    if n == 0:
        return 0.0, 0.0
    m = sum(values) / n
    var = sum((v - m) ** 2 for v in values) / n
    return m, math.sqrt(var)


def latency_anomaly(baseline: list[float], recent: list[float],
                    z_threshold: float = 3.0) -> tuple[bool, str]:
    """True when recent latency is statistically and practically elevated."""
    if len(baseline) < 50 or len(recent) < 5:
        return False, "insufficient data"
    bm, bs = mean_std(baseline)
    rm, _ = mean_std(recent)
    if bs == 0:
        return False, "flat baseline"
    z = (rm - bm) / bs
    elevated = z >= z_threshold and rm >= bm * 1.5 and rm - bm >= 5.0
    msg = f"recent avg {rm:.0f} ms vs baseline {bm:.0f}±{bs:.0f} ms (z={z:.1f})"
    return elevated, msg


# -- prediction incident management ------------------------------------------------

def _manage(engine, key: str, active: bool, title: str, detail: str,
            metric_value: float | None = None, announce: bool = True):
    """Open/refresh/close a prediction incident, with hysteresis.

    A trend hovering at its threshold used to open and resolve on alternate
    hourly runs. Now it must hold for `open_runs` consecutive runs to open and
    be gone for `close_runs` to close; one that clears and comes back within
    `realert_hours` is recorded for the digest instead of pushed again. After
    opening, it re-notifies only if it worsens by 25%.

    Returns (incident, channel) when it just opened, else None. With
    announce=False the caller sends the open notification itself.
    """
    db = engine.db
    cfg = engine.cfg.predictions
    now = time.time()
    inc = db.query_one(
        "SELECT * FROM incidents WHERE key=? AND closed IS NULL", (key,)
    )
    streak_key = f"predict_streak:{key}"
    prev = int(db.kv_get(streak_key) or 0)
    streak = streak_step(prev, active)
    if inc is None and not active:
        if prev != 0:
            db.kv_set(streak_key, "0")
        return None
    db.kv_set(streak_key, str(streak))
    sig_key = f"predict_sig:{key}"

    if inc is None:
        if streak < cfg.open_runs:
            return None
        last = db.query_one(
            "SELECT MAX(closed) AS closed FROM incidents WHERE key=? AND closed IS NOT NULL",
            (key,),
        )
        channel = engine.policy.route(key, now)
        if last and last["closed"] and now - last["closed"] < cfg.realert_hours * 3600:
            channel = quieter(channel, DIGEST)  # same trend again: not news
        inc_id = engine.open_incident(key, "prediction", "warn", title, detail)
        inc = db.query_one("SELECT * FROM incidents WHERE id=?", (inc_id,))
        if metric_value is not None:
            db.kv_set(sig_key, str(metric_value))
        if announce:
            engine.notifier.incident_opened(inc, channel=channel)
            if channel == PUSH:
                engine.mark_notified(inc_id, now)
        return inc, channel

    if active:
        db.execute("UPDATE incidents SET detail=?, title=? WHERE id=?",
                   (detail, title, inc["id"]))
        last_sig = db.kv_get(sig_key)
        if (metric_value is not None and last_sig is not None
                and metric_value < float(last_sig) * 0.75):
            db.kv_set(sig_key, str(metric_value))
            if inc["last_notified"] > 0:
                channel = engine.policy.incident_channel(inc, now)
                engine.notifier.raw(
                    f"Worsening: {title}", detail,
                    priority=max(3, engine.notifier.prio("warn")),
                    tags=["crystal_ball"], channel=channel, incident_id=inc["id"],
                )
                if channel == PUSH:
                    engine.mark_notified(inc["id"], now)
        return None

    if streak <= -cfg.close_runs:
        closed = engine.close_incident(inc["id"])
        db.kv_set(streak_key, "0")
        if closed and inc["last_notified"] > 0:
            engine.notifier.incident_closed(
                closed, annotation=" — trend back to normal",
                channel=engine.policy.route(key, now), low=True,
            )
    return None


def _series_by_label(db, metric: str, since: float, label: str) -> dict[str, list]:
    groups: dict[str, list[tuple[float, float]]] = defaultdict(list)
    for row in db.query(
        "SELECT ts, labels, value FROM samples WHERE metric=? AND ts>=? ORDER BY ts",
        (metric, since),
    ):
        name = json.loads(row["labels"]).get(label, "")
        groups[name].append((row["ts"], row["value"]))
    return groups


# -- main entry ---------------------------------------------------------------------

async def run(engine) -> None:
    cfg = engine.cfg.predictions
    if not cfg.enabled:
        return
    now = time.time()
    _disk_fill(engine, now, cfg)
    await _memory_leaks(engine, now, cfg)
    _wan_latency(engine, now, cfg)


def _disk_fill(engine, now: float, cfg) -> None:
    db = engine.db
    used = _series_by_label(db, "truenas.pool.used_bytes", now - 7 * 86400, "pool")
    sizes = _series_by_label(db, "truenas.pool.size_bytes", now - 7 * 86400, "pool")
    for pool, points in used.items():
        size_points = sizes.get(pool)
        if not size_points:
            continue
        capacity = size_points[-1][1]
        eta = fill_eta_days(points, capacity, cfg.disk_min_points, 24.0)
        active = eta is not None and eta < cfg.disk_warn_days
        if eta is not None:
            log.info("pool %s fill ETA: %.1f days", pool, eta)
        used_pct = points[-1][1] / capacity * 100 if capacity else 0
        detail = (
            f"Pool '{pool}' is {used_pct:.0f}% full and trending to 100% in "
            f"~{eta:.1f} days at the current growth rate. Free up space or expand "
            f"before ZFS performance degrades." if eta is not None else ""
        )
        _manage(engine, f"predict.disk.{pool}", active,
                f"Pool {pool} filling up (~{eta:.0f}d left)" if eta is not None else
                f"Pool {pool} fill trend", detail, metric_value=eta)


async def _offer_leak_restart(engine, name: str, key: str, opened=None) -> None:
    """One restart offer per leak incident, via the normal approval flow.

    `opened` is _manage()'s (incident, channel) when the incident opened on
    this run: its announcement and the restart offer then go out as ONE
    message instead of two."""
    now = time.time()
    inc, channel = opened if opened else (None, PUSH)
    if inc is None:
        inc = engine.db.query_one(
            "SELECT * FROM incidents WHERE key=? AND closed IS NULL", (key,)
        )
        if not inc:
            return
        channel = engine.policy.incident_channel(inc, now)
    plan = None
    already = engine.db.query_one(
        "SELECT id FROM actions WHERE incident_id=?", (inc["id"],)
    )
    if not already and channel != MUTE:
        check = CheckResult(
            key, FAIL, inc["detail"], severity="warn",
            meta={"name": f"Container {name}",
                  "remediation": {"kind": "memleak_restart", "name": name}},
        )
        # An approval nobody will see (digest-routed) is not worth creating.
        plan = await engine.remediator.consider(inc, check, auto_only=channel != PUSH)
    if plan and plan[0] == "auto":  # only via explicit user override
        if opened:
            engine.notifier.incident_opened(
                inc, fix_note=f"Auto-fix: {plan[1]['label']}", channel=channel)
        await engine.remediator.execute(plan[1])
    elif plan and plan[0] == "approve":
        if opened:
            engine.notifier.incident_opened(inc, approval=plan[1], channel=channel)
        else:
            engine.notifier.fix_offer(inc, plan[1], channel=channel)
    elif opened:
        engine.notifier.incident_opened(inc, channel=channel)
    else:
        return
    if channel == PUSH:
        engine.mark_notified(inc["id"], now)


async def _memory_leaks(engine, now: float, cfg) -> None:
    db = engine.db
    window = cfg.mem_leak_window_hours * 3600
    series = _series_by_label(db, "docker.container.mem_bytes", now - window, "name")
    host_rows = db.query(
        "SELECT value FROM samples WHERE metric='truenas.host.mem_total_bytes' "
        "ORDER BY ts DESC LIMIT 1"
    )
    if not host_rows:
        return
    host_total = host_rows[0]["value"]
    for name, points in series.items():
        if len(points) < 12 or points[-1][0] - points[0][0] < window * 0.5:
            continue
        slope, _, r2 = linear_fit(points)
        if slope <= 0 or r2 < cfg.mem_leak_min_r2:
            _manage(engine, f"predict.memleak.{name}", False, "", "")
            continue
        per_hour = slope * 3600
        if per_hour < 512 * 1024:  # ignore < 0.5 MB/h drift
            _manage(engine, f"predict.memleak.{name}", False, "", "")
            continue
        current = points[-1][1]
        eta_days = (host_total * HOST_RAM_CEILING - current) / slope / 86400
        active = 0 <= eta_days < LEAK_WARN_DAYS
        detail = (
            f"Container '{name}' memory is climbing steadily "
            f"(+{per_hour / 1024 / 1024:.0f} MB/h, fit r²={r2:.2f}, "
            f"now {current / 1024 / 1024:.0f} MB). At this rate host RAM is exhausted in "
            f"~{eta_days:.1f} days. Likely a memory leak — a restart will reclaim it."
        )
        opened = _manage(engine, f"predict.memleak.{name}", active,
                         f"Possible memory leak: {name}", detail,
                         metric_value=eta_days, announce=False)
        if active:
            await _offer_leak_restart(engine, name, f"predict.memleak.{name}", opened)

    # A container that was removed leaves no samples to clear its prediction.
    for inc in db.query(
        "SELECT key FROM incidents WHERE closed IS NULL AND key LIKE 'predict.memleak.%'"
    ):
        if inc["key"][len("predict.memleak."):] not in series:
            _manage(engine, inc["key"], False, "", "")


def _wan_latency(engine, now: float, cfg) -> None:
    db = engine.db
    rows = db.query(
        "SELECT ts, value FROM samples WHERE metric='wan.ping.latency_ms' AND ts>=? ORDER BY ts",
        (now - 7 * 86400,),
    )
    hour_ago = now - 3600
    baseline = [r["value"] for r in rows if r["ts"] < hour_ago]
    recent = [r["value"] for r in rows if r["ts"] >= hour_ago]
    elevated, msg = latency_anomaly(baseline, recent, cfg.latency_z_threshold)
    detail = (
        f"Internet latency is significantly above normal: {msg}. "
        "Possible ISP degradation, line trouble, or local congestion."
    )
    _manage(engine, "predict.wan.latency", elevated, "Internet latency degrading", detail)
