"""One outbound VM pool per dedicated controller queue, over a private WireGuard link.

The controller alone accepts submissions. The unprivileged worker only talks to its
configured controller and the local JobStore. Its job UUID is stable across retries.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import socket
import tempfile
import threading
import time
import uuid

from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.jobs.factory import build_job_store_from_env

from .auth import BearerAuth, load_api_key
from .body_cap import BodyCap
from .knobs import ENGINE, env_int, upload_mb

log = logging.getLogger("winval.pull")
CHUNK = 1 << 20
RESULT_LIMIT = 8 << 20
DONE = JobStatus.DONE
FAILED = JobStatus.FAILED
RUNNING = JobStatus.RUNNING


def checked_path(root, jid, name):
    if str(uuid.UUID(jid)) != jid or not isinstance(name, str) or not name or name in ('.', '..'):
        raise ValueError("invalid spool identity")
    if Path(name).name != name or '\x00' in name or len(name.encode()) > 255:
        raise ValueError("invalid input name")
    return root / jid / "input" / name


def controller(store, root, key, peer):
    """Separate from the submitter API. Never expose either credential to the other."""
    from fastapi import FastAPI, Header, HTTPException, Response
    from fastapi.responses import StreamingResponse

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    lock = threading.Lock()

    @app.middleware("http")
    async def check_peer(request, call_next):
        if not request.client or request.client.host != peer:
            return Response(status_code=403)
        return await call_next(request)

    def active(jid, claim):
        job = store.get(jid)
        if (not job or job.engine != ENGINE or job.status != RUNNING or not claim
                or not hmac.compare_digest((job.claim_id or "").encode(), claim.encode())):
            raise HTTPException(409, "not the active claim")
        return job

    @app.post("/claim")
    def claim():
        # A lost reply, network outage or restart replays the same outstanding job.
        # There is one pool and one controller process, no reassignment on timeout.
        with lock:
            running = store.list(status=RUNNING, limit=1)
            job = running[0] if running else store.claim_next(engine=ENGINE)
            if job is None:
                return Response(status_code=204)
            if job.engine != ENGINE or not job.claim_id:
                raise HTTPException(409, "invalid queue")
            return dict(job_id=job.job_id, claim=job.claim_id, filename=job.filename,
                        params=job.params, sha256=job.input_sha256)

    @app.get("/input/{jid}")
    def get_input(jid: str, x_claim: str = Header()):
        job = active(jid, x_claim)
        path = checked_path(root, jid, job.filename)
        if not path.is_file():
            raise HTTPException(410, "input unavailable")

        def chunks():
            with path.open('rb') as f:
                while data := f.read(CHUNK):
                    yield data

        return StreamingResponse(chunks(), media_type="application/octet-stream")

    @app.post("/result/{jid}")
    def result(jid: str, body: dict, x_claim: str = Header()):
        job = active(jid, x_claim)
        status = body.get("status")
        summary = body.get("summary")
        if (status not in (DONE.value, FAILED.value) or not isinstance(summary, dict)
                or body.get('sha256') != job.input_sha256):
            raise HTTPException(400, "invalid completion")
        if not store.update_if_status(jid, RUNNING, expect_claim_id=x_claim,
                                      status=JobStatus(status), result_summary=summary,
                                      finished_at=time.time(), worker_runtime="vm",
                                      error="VM validation failed" if status == FAILED.value else None):
            raise HTTPException(409, "claim changed")
        path = checked_path(root, jid, job.filename)
        try:
            path.unlink(missing_ok=True)
            path.parent.rmdir()
            path.parent.parent.rmdir()
        except OSError:
            log.warning("controller spool cleanup required for %s", jid)
        log.info("committed %s %s", jid, status)
        return Response(status_code=204)

    return BearerAuth(BodyCap(app, RESULT_LIMIT), key)


def stage(store, root, task, response, limit):
    """Publish a complete digest-checked input before making its job claimable."""
    jid = task["job_id"]
    name = task["filename"]
    path = checked_path(root, jid, name)
    params = task.get("params") or {}
    if not isinstance(params, dict) or any(
            v not in {"AUTHENTICODE_REV": ("online", "offline", "none"),
                      "AUTHENTICODE_SCRIPTS": ("ps", "native")}.get(k, ())
            for k, v in params.items()):
        raise ValueError("invalid job parameters")
    if not re.fullmatch("[a-f0-9]{64}", task["sha256"]):
        raise ValueError("invalid digest")
    path.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    count = 0
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            while data := response.read(CHUNK):
                count += len(data)
                if count > limit:
                    raise ValueError("oversized input")
                digest.update(data)
                f.write(data)
            if digest.hexdigest() != task["sha256"]:
                raise ValueError("input digest mismatch")
            f.flush()
            os.fsync(f.fileno())
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)
    job = Job.new(engine=ENGINE, filename=name)
    job.job_id = jid
    job.params = params
    job.input_sha256 = task["sha256"]
    job.result_dir = str(root / jid)
    store.create(job)
    log.info("staged %s for local VM", jid)


class TunnelConnection(http.client.HTTPConnection):
    """Fail closed when the WireGuard device is offline, even with a default LAN route."""

    def connect(self):
        device = os.environ["WINVAL_WG_INTERFACE"].encode("ascii")
        if not device or len(device) >= 16:
            raise ValueError("invalid WireGuard interface")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device + b"\0")
            sock.connect((self.host, self.port))
            self.sock = sock
        except BaseException:
            sock.close()
            raise


class Worker:
    def __init__(self, store, root, key, host, port):
        self.store, self.root = store, root
        self.key, self.host, self.port = key, host, port
        self.limit = upload_mb() * CHUNK

    def request(self, path, claim=None, body=None, task=None):
        # Numeric WireGuard peer, no redirects, environment proxies or server-supplied URLs.
        conn = TunnelConnection(self.host, self.port, timeout=45)
        headers = {"Authorization": "Bearer " + self.key}
        if claim:
            headers["X-Claim"] = claim
        if body:
            headers["Content-Type"] = "application/json"
        try:
            conn.request("GET" if task else "POST", path, body=body, headers=headers)
            with conn.getresponse() as r:
                if r.status == 204 and task is None:
                    return None
                if task and r.status == 410:
                    raise ValueError("controller input unavailable")
                if r.status != 200:
                    raise RuntimeError("controller returned %s" % r.status)
                if task:
                    stage(self.store, self.root, task, r, self.limit)
                    return None
                raw = r.read(65537)
                if len(raw) > 65536:
                    raise ValueError("oversized manifest")
                return json.loads(raw)
        finally:
            conn.close()

    def tick(self):
        task = self.request("/claim")
        if task is None:
            return
        jid, claim = task["job_id"], task["claim"]
        checked_path(self.root, jid, task["filename"])
        local = self.store.get(jid)
        if local is None:
            try:
                self.request("/input/" + jid, claim, task=task)
                return
            except ValueError:
                log.error("refused invalid input for %s", jid)
                status, summary = FAILED, {}
        elif (local.engine != ENGINE or local.input_sha256 != task["sha256"]
              or local.filename != task["filename"] or (local.params or {}) != (task.get("params") or {})):
            raise RuntimeError("local identity conflict")
        elif local.status in (RUNNING, JobStatus.QUEUED):
            return
        else:
            status = DONE if local.status == DONE else FAILED
            summary = local.result_summary or {}
        body = json.dumps(dict(status=status.value, summary=summary, sha256=task["sha256"])).encode()
        if len(body) > RESULT_LIMIT:
            body = json.dumps(dict(status=FAILED.value, summary={}, sha256=task["sha256"])).encode()
        self.request("/result/" + jid, claim, body)
        log.info("returned %s to controller", jid)


def main():
    logging.basicConfig(level=logging.INFO)
    key = load_api_key()
    if not key:
        raise SystemExit("pull requires authentication")
    root = Path(os.environ["WINVAL_JOB_ROOT"])
    store = build_job_store_from_env()
    peer = ipaddress.ip_address(os.environ["WINVAL_WG_PEER"])
    if peer.version != 4 or not peer.is_private or peer.is_unspecified or peer.is_loopback:
        raise SystemExit("expected private WireGuard peer")
    if os.environ["WINVAL_ROLE"] == "controller":
        import uvicorn
        uvicorn.run(controller(store, root, key, str(peer)), host=str(ipaddress.IPv4Address(os.environ["WINVAL_WG_BIND"])),
                    port=env_int("WINVAL_PORT", 18559, floor=1),
                    proxy_headers=False, access_log=False)
    elif os.environ["WINVAL_ROLE"] == "worker":
        worker = Worker(store, root, key, str(peer), env_int("WINVAL_PORT", 18559, floor=1))
        delay = 1
        marker = os.environ.get("WINVAL_POLL_MARKER")
        while True:
            try:
                worker.tick()
                if marker:
                    Path(marker).touch(mode=0o644)
                delay = 1
            except Exception as exc:
                log.warning("pull retry after %s", type(exc).__name__)
                delay = min(30, delay * 2)
            time.sleep(delay)
    else:
        raise SystemExit("unknown WINVAL_ROLE")


if __name__ == "__main__":
    main()
