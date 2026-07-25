"""AdGuard Home collector: availability, protection status, query stats.

If protection is found disabled it can auto re-enable after a configurable
grace period (so intentionally pausing it for testing doesn't fight you).
A deliberate pause driven from Home Assistant (a dashboard button that turns
protection off and starts a timer) is exempt entirely — see `pause_entity`.
"""
from __future__ import annotations

import logging
import time
from urllib.parse import urlparse

import httpx

from ..models import FAIL, OK, WARN, CheckResult, CollectorOutput, Sample
from .base import Collector

log = logging.getLogger("netwatch.adguard")


def normalize_processing_ms(value: float) -> float:
    """AdGuard versions disagree on units; small values are seconds."""
    return value * 1000 if value < 10 else value


# States that mean the pause sentinel is *not* holding. Everything else that HA
# can actually answer (on/active/paused/true/…) counts as held: a timer whose
# countdown was stopped mid-pause is still an operator saying "leave it off".
_PAUSE_RELEASED = {"off", "idle", "false", "0", "none", "closed"}


def classify_pause_state(state: str | None) -> bool | None:
    """Is the pause sentinel holding? None = HA gave no usable answer, so the
    caller should keep whatever it decided last rather than guess."""
    if state is None:
        return False  # entity doesn't exist — no evidence of an intentional pause
    s = state.strip().lower()
    if s in ("unknown", "unavailable", ""):
        return None
    return s not in _PAUSE_RELEASED


class AdguardCollector(Collector):
    id = "adguard"

    def __init__(self, cfg, db):
        super().__init__(cfg, db)
        self.interval = cfg.poll.fast
        self.acfg = cfg.adguard
        auth = (self.acfg.username, self.acfg.password) if self.acfg.username else None
        self._http = httpx.AsyncClient(base_url=self.acfg.url, auth=auth, timeout=10)
        self._disabled_since: float | None = None
        self._pause_held = False

    async def aclose(self) -> None:
        await self._http.aclose()

    async def _pause_sentinel(self) -> tuple[bool, str]:
        """(held, note) for the configured HA pause entity. Errors are sticky —
        an unreachable HA must not turn a deliberate pause back on; the worst
        case is ad-blocking staying off a while longer, which beats overriding
        the operator."""
        entity = self.acfg.pause_entity
        if not entity:
            return False, ""
        ha = self.peers.get("ha")
        if ha is None:
            return False, f"{entity} unreadable — Home Assistant is not enabled"
        try:
            state = await ha.entity_state(entity)
        except Exception as exc:  # noqa: BLE001 — HA down: hold the last verdict
            log.debug("pause entity %s unreadable: %s", entity, exc)
            return self._pause_held, (
                f"{entity} unreadable ({exc}); holding last known state"
            )
        if state is None:
            log.warning("pause entity %s does not exist in Home Assistant", entity)
            self._pause_held = False
            return False, f"pause entity {entity} does not exist — check ADGUARD_PAUSE_ENTITY"
        verdict = classify_pause_state(state)
        if verdict is None:
            return self._pause_held, f"{entity} is unavailable; holding last known state"
        self._pause_held = verdict
        if verdict:
            return True, f"{entity} is active"
        return False, ""

    def _down_meta(self) -> dict:
        """Remediation ladder for AdGuard-unreachable: restart the HA add-on
        first; if that's exhausted (or unavailable), fail the LAN's DHCP DNS
        over to the first *healthy* candidate (e.g. secondary AdGuard, then a
        public resolver) until AdGuard recovers."""
        meta: dict = {"name": "AdGuard Home"}
        if self.acfg.ha_addon and self.cfg.home_assistant.enabled:
            meta["remediation"] = {
                "kind": "ha_addon_restart", "addon": self.acfg.ha_addon,
                "name": "AdGuard Home add-on",
            }
        if self.acfg.failover_dns and self.cfg.unifi.enabled:
            host = urlparse(self.acfg.url).hostname or ""
            candidates = [s.strip() for s in self.acfg.failover_dns.split(",")
                          if s.strip()]
            if host and candidates:
                meta["remediation_fallbacks"] = [{
                    "kind": "dns_failover", "adguard_ip": host,
                    "candidates": candidates, "name": "LAN DNS",
                }]
        return meta

    async def collect(self) -> CollectorOutput:
        out = CollectorOutput()
        now = time.time()
        t0 = time.perf_counter()
        try:
            r = await self._http.get("/control/status")
            r.raise_for_status()
        except httpx.HTTPStatusError as exc:
            msg = f"HTTP {exc.response.status_code}"
            if exc.response.status_code in (401, 403):
                msg += " — check ADGUARD_USERNAME / ADGUARD_PASSWORD"
            out.checks.append(CheckResult("adguard.api", FAIL, msg,
                                          meta={"name": "AdGuard Home"}))
            return out
        except Exception as exc:  # noqa: BLE001
            out.checks.append(CheckResult("adguard.api", FAIL, f"unreachable: {exc}",
                                          meta=self._down_meta()))
            return out

        latency_ms = (time.perf_counter() - t0) * 1000
        status = r.json()
        out.samples.append(Sample("adguard.api_latency_ms", latency_ms))
        out.checks.append(CheckResult(
            "adguard.api", OK, f"v{status.get('version', '?')}, {latency_ms:.0f} ms",
            meta={"name": "AdGuard Home"},
        ))

        # Protection state + auto re-enable grace logic
        if status.get("protection_enabled", True):
            self._disabled_since = None
            self._pause_held = False  # sticky verdict only spans one off-window
            out.checks.append(CheckResult(
                "adguard.protection", OK, "protection enabled", severity="warn",
                meta={"name": "AdGuard protection"},
            ))
        else:
            if self._disabled_since is None:
                self._disabled_since = now
            minutes = (now - self._disabled_since) / 60
            held, sentinel = await self._pause_sentinel()
            if held:
                # Deliberate pause: report it, but carry no remediation so
                # nothing here — or downstream — turns protection back on. The
                # grace clock keeps running, so if the sentinel clears and HA
                # never restored protection, the branch below picks it up.
                out.checks.append(CheckResult(
                    "adguard.protection", OK,
                    f"protection paused on purpose for {minutes:.0f} min "
                    f"({sentinel})", severity="warn",
                    meta={"name": "AdGuard protection"},
                ))
            else:
                grace = self.acfg.auto_reenable_after_minutes
                eligible = grace >= 0 and minutes >= grace
                if grace < 0:
                    note = "auto re-enable is off"
                elif eligible:
                    note = "auto re-enable due"
                else:
                    note = f"auto re-enable in {max(grace - minutes, 0):.0f} min"
                if sentinel:
                    note = f"{note}; {sentinel}"
                out.checks.append(CheckResult(
                    "adguard.protection", FAIL,
                    f"protection DISABLED for {minutes:.0f} min ({note})",
                    severity="warn",
                    meta={
                        "name": "AdGuard protection",
                        "remediation": {"kind": "enable_protection",
                                        "eligible": eligible,
                                        "name": "AdGuard protection"},
                    },
                ))

        # Stats: query volume, block rate, processing latency
        try:
            r = await self._http.get("/control/stats")
            r.raise_for_status()
            stats = r.json()
        except Exception as exc:  # noqa: BLE001
            log.debug("adguard stats failed: %s", exc)
            return out

        queries = stats.get("num_dns_queries") or 0
        blocked = stats.get("num_blocked_filtering") or 0
        out.samples.append(Sample("adguard.queries_24h", queries))
        if queries:
            out.samples.append(Sample("adguard.blocked_pct", blocked / queries * 100))
        avg = stats.get("avg_processing_time")
        if avg is not None:
            avg_ms = normalize_processing_ms(float(avg))
            out.samples.append(Sample("adguard.avg_processing_ms", avg_ms))
            if avg_ms > self.acfg.avg_processing_warn_ms:
                out.checks.append(CheckResult(
                    "adguard.latency", WARN,
                    f"slow DNS processing: avg {avg_ms:.0f} ms "
                    f"(threshold {self.acfg.avg_processing_warn_ms:.0f} ms) — "
                    "upstream DNS may be struggling",
                    severity="warn",
                    meta={"name": "AdGuard DNS latency", "depends_on": ["wan.ping"]},
                ))
            else:
                out.checks.append(CheckResult(
                    "adguard.latency", OK, f"avg {avg_ms:.1f} ms", severity="warn",
                    meta={"name": "AdGuard DNS latency"},
                ))
        return out

    # -- remediation executor ------------------------------------------------------

    async def set_protection(self, enabled: bool) -> str:
        r = await self._http.post("/control/protection", json={"enabled": enabled})
        if r.status_code == 404:  # older AdGuard Home
            verb = "enable" if enabled else "disable"
            r = await self._http.post(f"/control/{verb}_protection")
        r.raise_for_status()
        self._disabled_since = None
        return f"protection {'enabled' if enabled else 'disabled'}"
