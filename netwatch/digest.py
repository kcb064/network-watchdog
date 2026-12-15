"""Daily digest: everything the watchdog handled without bothering you.

Pure text building — the engine gathers the rows, this formats them.
"""
from __future__ import annotations

import time

from .notify import human_duration

MAX_OPEN = 10
MAX_QUIET = 15


def _until(ts: float | None) -> str:
    if ts is None:
        return "until removed"
    return "until " + time.strftime("%a %H:%M", time.localtime(ts))


def build_digest(
    now: float,
    open_incidents: list[dict],
    quiet_items: list[dict],
    rules: list[dict] | None = None,
    maintenance_until: float = 0.0,
    updates: dict[str, float] | None = None,
    pushed: int = 0,
    force: bool = False,
) -> tuple[str, str] | None:
    """Returns (title, message), or None when there is nothing worth sending."""
    if not open_incidents and not quiet_items and not force:
        return None

    lines: list[str] = []
    if open_incidents:
        lines.append(f"Open now ({len(open_incidents)}):")
        for inc in open_incidents[:MAX_OPEN]:
            flags = []
            if inc.get("acked"):
                flags.append("acknowledged")
            elif (inc.get("snoozed_until") or 0) > now:
                flags.append("snoozed")
            if inc.get("kind") == "prediction":
                flags.append("prediction")
            suffix = f" ({', '.join(flags)})" if flags else ""
            lines.append(
                f"• {inc['title']} — {human_duration(now - inc['opened'])}{suffix}"
            )
        if len(open_incidents) > MAX_OPEN:
            lines.append(f"• …and {len(open_incidents) - MAX_OPEN} more")

    if quiet_items:
        counts: dict[str, int] = {}
        for item in quiet_items:
            counts[item["title"]] = counts.get(item["title"], 0) + 1
        if lines:
            lines.append("")
        lines.append(f"Handled quietly ({len(quiet_items)}):")
        for title, n in list(counts.items())[:MAX_QUIET]:
            lines.append(f"• {title}" + (f" ×{n}" if n > 1 else ""))
        if len(counts) > MAX_QUIET:
            lines.append(f"• …and {len(counts) - MAX_QUIET} more on the dashboard")

    if not lines:
        lines.append("All quiet — nothing open, nothing handled quietly.")

    extras: list[str] = []
    if maintenance_until > now:
        extras.append(f"Maintenance mode is on {_until(maintenance_until)}.")
    if rules:
        shown = ", ".join(
            f"{r['pattern']} ({'muted' if r['mode'] == 'mute' else 'digest-only'}, "
            f"{_until(r.get('until'))})" for r in rules[:6]
        )
        extras.append(f"Rules: {shown}" + (" …" if len(rules) > 6 else ""))
    waiting = [f"{int(n)} {label}" for label, n in (updates or {}).items() if n and n > 0]
    if waiting:
        extras.append("Updates waiting: " + ", ".join(waiting) + ".")
    extras.append(f"{pushed} alert{'' if pushed == 1 else 's'} pushed in this period.")
    lines.append("")
    lines.extend(extras)

    parts = []
    if open_incidents:
        parts.append(f"{len(open_incidents)} open")
    if quiet_items:
        parts.append(f"{len(quiet_items)} handled quietly")
    title = "Daily digest: " + (", ".join(parts) if parts else "all quiet")
    return title, "\n".join(lines)
