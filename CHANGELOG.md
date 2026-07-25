# Changelog

## v0.3.0 — 2026-06-11

Reliability and remediation depth, all validated against the live homelab.

### Remediation
- **Health-probed DNS failover.** `ADGUARD_FAILOVER_DNS` now takes an ordered
  candidate list (e.g. `192.168.1.250,1.1.1.1`): when AdGuard stays down, the
  watchdog switches UniFi DHCP DNS to the first candidate that actually
  answers — your secondary AdGuard before a raw public resolver. A sweeper
  re-points mid-outage if the active target dies and upgrades back when a
  preferred candidate recovers (two agreeing probes before any change);
  originals are captured once so failback always restores the true config.
- **HA failed-integration ladder:** detect config entries stuck in
  `setup_error`/`setup_retry` by name → reload exactly those (auto) → restart
  HA Core (approval).
- **Memory-leak predictions now offer a restart** (approval) before the
  container OOMs; `never_touch` respected, verification skipped (the trend
  recovers slower than the window).
- Blocked ladder rungs now yield to later rungs instead of stalling the chain.
- **Deliberate AdGuard pauses are respected.** `ADGUARD_PAUSE_ENTITY` names a
  Home Assistant entity (e.g. the `timer.` a dashboard pause button starts):
  while it reads on/active, `adguard.protection` reports the pause as OK and
  carries no remediation, so nothing re-enables blocking behind your back. An
  HA outage holds the last known verdict rather than overriding you; once the
  sentinel clears with protection still off, the normal grace rules resume —
  so a pause whose HA automation failed to restore still gets fixed.

### Collectors
- **TrueNAS migrated to JSON-RPC 2.0 over WebSocket** (`/api/current`,
  25.04+), with sticky fallback to the deprecated REST API (removed in
  TrueNAS 26.04). Stops the REST-deprecation alerts.
- `WAN_DNS_SERVERS` env: probe an explicit resolver list (primary + secondary
  AdGuard + a public resolver) so a silently-broken replica is caught before
  a failover would point clients at it.
- Docker collector tracks per-container image-id changes (feeds bad-update
  detection).

### AI analyst
- Bundles now include a host-topology section derived from configured URLs
  (which services share a host, which are separate machines), a sample of
  unavailable HA entity ids, and image-change notes — fixing cross-host
  misdiagnoses. `AI_CONTEXT` adds operator facts the config can't reveal.
- Calibration: cross-host causation only via the network; timing correlation
  treated as weak evidence; diagnose the incident at hand.

## v0.2.0 — 2026-06-10

First tagged release. Everything below was built and battle-tested against a
live TrueNAS SCALE + Dockge + UniFi + Home Assistant + AdGuard homelab.

### Deploy & config
- Paste-to-deploy: a single `docker-compose.yml` configured entirely through
  environment variables — setting a service's vars enables its monitoring;
  `<X>_ENABLED` overrides; env always beats the optional `config.yaml`.
- Multi-arch images (amd64/arm64) published to
  `ghcr.io/kcb064/network-watchdog` on every push to `main` (`:latest`,
  `:sha-*`) and on version tags (`:X.Y.Z`).

### Monitoring & prediction
- Collectors: UniFi (controller, WAN/www subsystems, per-device health with
  uplink learning), Home Assistant (API, unavailable-entity spikes, failed
  integrations by name), AdGuard Home (API, protection state, DNS latency),
  Docker (crashes, health, restart loops, per-container stats, image-change
  tracking), TrueNAS (pools, alerts, SMART via alerts, host CPU/RAM), WAN
  (ICMP-with-TCP-fallback ping, split DNS probes, HTTP).
- Engine: 3-open/2-close hysteresis, flap detection that mutes alerts but not
  auto-fixes, root-cause attribution, still-open reminders, stale-check
  cleanup.
- Predictions: pool days-until-full, container memory-leak ETAs (with restart
  offers), WAN latency degradation vs 7-day baseline.

### Remediation
- Tiered autonomy (auto / approve / off; global modes) with single-use
  approval tokens delivered as ntfy action buttons and a dashboard panel.
- Lifeline semantics: connectivity-restoring fixes retry with doubling
  backoff instead of degrading to approvals that can't be delivered
  mid-outage.
- Fallback ladders (`remediation_fallbacks`): rungs advance when a rung is
  exhausted, blocked, or proven unhelpful. Shipped ladders:
  - AdGuard add-on restart → UniFi DHCP DNS failover (auto-reverts on
    recovery)
  - HA failed-integration reload → HA Core restart
  - container restart / PoE port cycle / UniFi device reboot / modem
    power-cycle via HA smart plug
- Fix verification ("didn't help" escalation), revertible mitigations,
  failed attempts re-enter consideration instead of parking incidents.

### AI incident analyst (opt-in)
- `ANTHROPIC_API_KEY` enables Claude-written diagnoses (probable cause /
  evidence / next steps) on critical opens, failed fixes, and unresolved
  fixes, plus an uncapped manual button per incident.
- Bundles include derived host topology, unavailable-entity samples,
  remediation history, metric summaries, container logs / HA error log
  (marked untrusted), and image-change notes. Read-only by design;
  capped and spaced automatic spend.

### Observability
- Dark-mode dashboard: status cards with sparklines, incidents, predictions,
  approvals, remediation audit log, AI analyses.
- ntfy notifications with persistent retry queue (survives WAN outages),
  recovery notices, flap notices; optional healthchecks.io dead man's switch.

## v0.1.0 — 2026-06-10 (untagged)

Initial scaffold: collectors, state-machine engine, SQLite storage, ntfy
notifications, tiered remediation registry, predictions, dashboard.
