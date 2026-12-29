"""Contact for the single authenticated pull peer. No worker listener."""
import time
from pathlib import Path

ROOT = Path("/run/loadout-claims")


def contact(marker="poll"):
    try:
        (ROOT / marker).touch()
    except OSError:
        # Optional telemetry must never interfere with delivery of a claim.
        pass


def _stamp(name, now):
    try:
        stamp = (ROOT / "winval" / name).stat().st_mtime
    except FileNotFoundError:
        stamp = 0
    if now < stamp <= now + 1:
        stamp = now
    return stamp


def snapshot():
    now = time.time()
    stamp = _stamp("poll", now)
    progress = _stamp("progress", now)
    active = progress > stamp and 0 <= now - progress <= 45
    latest = max(stamp, progress)
    online = None if latest > now else latest > 0 and now - latest <= 45
    return {"generated_at": now, "alerts": [],
            "config": {"claim_contact": True, "worker_online": online},
            "nodes": [{"node_id": "winval", "last_heartbeat_at": latest,
                       "last_claim_at": stamp, "dispatch_active": active,
                       "engines": [{"name": "authenticode", "last_claim_at": stamp}]}]}
