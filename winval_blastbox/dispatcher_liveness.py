"""Contact for the single authenticated pull peer. No worker listener."""
import time
from pathlib import Path

ROOT = Path("/run/loadout-claims")


def contact():
    try:
        (ROOT / "poll").touch()
    except OSError:
        # Optional telemetry must never interfere with delivery of a claim.
        pass


def snapshot():
    try:
        stamp = (ROOT / "winval" / "poll").stat().st_mtime
    except FileNotFoundError:
        stamp = 0
    now = time.time()
    if now < stamp <= now + 1:
        stamp = now
    online = None if stamp > now else stamp > 0 and now - stamp <= 45
    return {"generated_at": now, "alerts": [],
            "config": {"claim_contact": True, "worker_online": online},
            "nodes": [{"node_id": "winval", "last_heartbeat_at": stamp,
                       "last_claim_at": stamp, "dispatch_active": False,
                       "engines": [{"name": "authenticode", "last_claim_at": stamp}]}]}
