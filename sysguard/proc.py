"""Parsers for read-only Linux proc files."""

import math


def parse_meminfo(text: str) -> dict[str, int]:
    """Return integer-valued /proc/meminfo fields, skipping malformed lines."""
    fields: dict[str, int] = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        parts = value.split()
        if not parts:
            continue
        try:
            number = int(parts[0])
        except ValueError:
            continue
        if number < 0:
            continue
        fields[key.strip()] = number
    return fields


def parse_loadavg(text: str) -> dict[str, float | int]:
    """Parse /proc/loadavg into 1/5/15 minute averages and process counts."""
    parts = text.split()
    if len(parts) < 5:
        return {}
    try:
        runnable, total = (int(p) for p in parts[3].split("/"))
        windows = [float(p) for p in parts[:3]]
        last_pid = int(parts[4])
        if any(not math.isfinite(w) or w < 0 for w in windows):
            return {}
        # The kernel never reports a negative count, a zero denominator,
        # more runnable than total, or a negative pid (#158): reject the line
        # so the load check degrades to unknown instead of publishing it.
        if runnable < 0 or total <= 0 or runnable > total or last_pid < 0:
            return {}
        return {
            "one": windows[0], "five": windows[1], "fifteen": windows[2],
            "runnable": runnable, "total": total, "last_pid": last_pid,
        }
    except (ValueError, TypeError):
        return {}
