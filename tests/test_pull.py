import hashlib
import io
import json

import pytest
from fastapi.testclient import TestClient

from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.jobs.sql_store import SqlJobStore
from winval_blastbox.pull import Worker, checked_path, controller, stage


def test_durable_claim_and_completion(tmp_path, monkeypatch):
    from winval_blastbox import dispatcher_liveness as live
    monkeypatch.setattr(live, "ROOT", tmp_path)
    url = f"sqlite:///{tmp_path}/store.db"
    store = SqlJobStore(url)
    job = Job.new(engine="authenticode", filename="sample.exe")
    job.result_dir = str(tmp_path / job.job_id)
    data = b"fixture"
    job.input_sha256 = hashlib.sha256(data).hexdigest()
    path = checked_path(tmp_path, job.job_id, job.filename)
    path.parent.mkdir(parents=True)
    path.write_bytes(data)
    store.create(job)
    key = "x" * 48
    with TestClient(controller(store, tmp_path, key, "testclient")) as c:
        assert c.post("/claim").status_code == 401
        c.headers["Authorization"] = "Bearer " + key
        task = c.post("/claim").json()
        assert task["job_id"] == job.job_id
    with TestClient(controller(SqlJobStore(url), tmp_path, key, "testclient")) as c:
        c.headers["Authorization"] = "Bearer " + key
        assert c.post("/claim").json() == task
        c.headers["X-Claim"] = "wrong"
        assert c.get("/input/" + job.job_id).status_code == 409
        c.headers["X-Claim"] = task["claim"]
        assert c.get("/input/" + job.job_id).content == data
        assert (tmp_path / "progress").exists()
        body = dict(status="done", summary={"status": "NotSigned"}, sha256=task["sha256"])
        result = "/result/" + job.job_id
        assert c.post(result, json={**body,"sha256":"wrong"}).status_code == 400
        assert c.post(result, json=body).status_code == 204
        assert c.post(result, json=body).status_code == 409
        assert not path.exists()
        assert c.post("/claim").status_code == 204
        assert store.get(job.job_id).status == JobStatus.DONE
    with TestClient(controller(store, tmp_path, key, "other")) as c:
        c.headers["Authorization"] = "Bearer " + key
        assert c.post("/claim").status_code == 403


def test_stage_bounds_and_result_retry(tmp_path):
    store = SqlJobStore(f"sqlite:///{tmp_path}/local.db")
    jid = Job.new(engine="authenticode", filename="test.exe").job_id
    task = dict(job_id=jid, filename="test.exe", sha256=hashlib.sha256(b"abc").hexdigest(), claim="proof")
    for change, data in [({},b"bad"),({},b"abcd"),({"filename":"../oops"},b"abc"),
                         ({"job_id":".."},b"abc"),({"params":{"bad":"1"}},b"abc")]:
        with pytest.raises(ValueError):
            stage(store, tmp_path, {**task, **change}, io.BytesIO(data), 3)
        assert store.get(jid) is None
    stage(store, tmp_path, task, io.BytesIO(b"abc"), 3)
    local = store.claim_next(engine="authenticode")
    assert local.job_id == jid
    worker = Worker(store,tmp_path,"key","127.0.0.1",1234)
    calls = []

    def request(path, claim=None, body=None):
        if path == "/claim":
            return task
        assert path == "/result/" + jid and claim == "proof"
        calls.append(json.loads(body))
        if len(calls) == 1:
            raise ConnectionError

    worker.request = request
    worker.tick()
    assert not calls
    store.update_if_status(jid, JobStatus.RUNNING, expect_claim_id=local.claim_id,
                           status=JobStatus.DONE, result_summary={"status":"NotSigned"})
    with pytest.raises(ConnectionError):
        worker.tick()
    worker.tick()
    assert calls[0] == calls[1]
    assert calls[0]["summary"] == {"status":"NotSigned"}
    assert store.claim_next(engine="authenticode") is None


def test_controller_reconciles_terminal_inputs(tmp_path):
    store = SqlJobStore(f"sqlite:///{tmp_path}/local.db")
    for status in [JobStatus.DONE, JobStatus.QUEUED]:
        job = Job.new(engine="authenticode", filename="file")
        job.status = status
        store.create(job)
        path = checked_path(tmp_path, job.job_id, job.filename)
        path.parent.mkdir(parents=True)
        path.write_bytes(b"sample")
        controller(store, tmp_path, "x"*48, "testclient")
        assert path.exists() == (status == JobStatus.QUEUED)


def test_stalled_vm_does_not_block_next_job(tmp_path):
    store = SqlJobStore(f"sqlite:///{tmp_path}/local.db")
    job = Job.new(engine="authenticode", filename="file")
    job.input_sha256 = "a"*64
    store.create(job)
    local = store.claim_next(engine="authenticode")
    store.update_if_status(job.job_id, JobStatus.RUNNING, expect_claim_id=local.claim_id, started_at=10)
    worker = Worker(store, tmp_path, "key", "127.0.0.1", 1234)
    replies = []

    def request(path, claim=None, body=None):
        if path == "/claim":
            return dict(job_id=job.job_id, filename="file", claim="proof", sha256=job.input_sha256)
        replies.append(json.loads(body))

    worker.request = request
    worker.tick()
    assert store.get(job.job_id).status == JobStatus.FAILED
    assert replies[0]["status"] == "failed"


def test_progress_while_downloading(tmp_path, monkeypatch):
    marker = tmp_path / "poll"
    monkeypatch.setenv("WINVAL_POLL_MARKER", str(marker))
    store = SqlJobStore(f"sqlite:///{tmp_path}/local.db")
    task = dict(job_id=Job.new(engine="authenticode", filename="file").job_id,
                filename="file", sha256=hashlib.sha256(b"abc").hexdigest())

    class Stream(io.BytesIO):
        def read(self, n):
            if self.tell():
                assert marker.exists()
            return super().read(n)

    stage(store, tmp_path, task, Stream(b"abc"), 3)


def test_upgrade_refuses_to_restore_ingress(tmp_path):
    import os
    from pathlib import Path
    import subprocess

    (tmp_path / "pull.env").touch()
    result = subprocess.run(["sh", str(Path(__file__).parents[1] / "deploy/upgrade.sh"), "main", "--restart"],
                            env={**os.environ, "WINVAL_SKIP_ROOT_CHECK": "1", "WINVAL_ETC": str(tmp_path),
                                 "WINVAL_ROOT": str(tmp_path / "absent")}, capture_output=True)
    assert result.returncode and b"outbound workers" in result.stderr


def test_reconcile_rowless_input_only_after_grace(tmp_path):
    import os
    store = SqlJobStore(f"sqlite:///{tmp_path}/local.db")
    for old in (False, True):
        job = Job.new(engine="authenticode", filename="file")
        path = checked_path(tmp_path, job.job_id, job.filename)
        path.parent.mkdir(parents=True)
        path.write_bytes(b"interrupted")
        if old:
            for p in (path, path.parent, path.parent.parent):
                os.utime(p, (1, 1))
        controller(store, tmp_path, "x"*48, "testclient")
        assert path.exists() != old


def test_publish_syncs_directories_before_queueing(tmp_path, monkeypatch):
    import os
    import stat

    store = SqlJobStore(f"sqlite:///{tmp_path}/local.db")
    jid = Job.new(engine="authenticode", filename="file").job_id
    task = dict(job_id=jid, filename="file", sha256=hashlib.sha256(b"abc").hexdigest())
    synced = []
    original = os.fsync

    def record(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            assert store.get(jid) is None
            synced.append(os.fstat(fd).st_ino)
        original(fd)

    monkeypatch.setattr(os, "fsync", record)
    stage(store, tmp_path, task, io.BytesIO(b"abc"), 3)
    assert synced == [p.stat().st_ino for p in (tmp_path / jid / "input", tmp_path / jid, tmp_path)]


def test_contact_only_after_authenticated_poll(tmp_path, monkeypatch):
    from winval_blastbox import dispatcher_liveness as live

    node = tmp_path / "winval"
    node.mkdir()
    key = "x" * 48
    store = SqlJobStore(f"sqlite:///{tmp_path}/store.db")
    monkeypatch.setattr(live, "ROOT", node)
    with TestClient(controller(store, tmp_path, key, "testclient")) as c:
        assert c.post("/claim").status_code == 401
        assert not (node / "poll").exists()
        c.headers["Authorization"] = "Bearer " + key
        assert c.post("/claim").status_code == 204
    monkeypatch.setattr(live, "ROOT", tmp_path)
    view = live.snapshot()
    assert view["config"]["worker_online"] is True
    assert view["nodes"][0]["engines"][0]["name"] == "authenticode"
    monkeypatch.setattr(live.time, "time", lambda: view["generated_at"] + 46)
    assert live.snapshot()["config"]["worker_online"] is False


def test_invalid_replay_does_not_renew_contact(tmp_path, monkeypatch):
    from winval_blastbox import dispatcher_liveness as live

    monkeypatch.setattr(live, "ROOT", tmp_path)
    store = SqlJobStore(f"sqlite:///{tmp_path}/store.db")
    job = Job.new(engine="authenticode", filename="sample.exe")
    store.create(job)
    store.update(job.job_id, status=JobStatus.RUNNING)
    key = "x" * 48
    with TestClient(controller(store, tmp_path, key, "testclient")) as c:
        c.headers["Authorization"] = "Bearer " + key
        assert c.post("/claim").status_code == 409
    assert not (tmp_path / "poll").exists()


def test_download_keeps_contact_without_faking_a_poll(tmp_path, monkeypatch):
    import os
    from winval_blastbox import dispatcher_liveness as live
    node = tmp_path / "winval"
    node.mkdir()
    monkeypatch.setattr(live, "ROOT", node)
    live.contact()
    os.utime(node / "poll", (100, 100))
    live.contact("progress")
    monkeypatch.setattr(live, "ROOT", tmp_path)
    view = live.snapshot()
    assert view["config"]["worker_online"] is True
    assert view["nodes"][0]["dispatch_active"] is True
    assert view["nodes"][0]["last_claim_at"] == 100
    monkeypatch.setattr(live.time, "time", lambda: view["generated_at"] + 46)
    assert live.snapshot()["config"]["worker_online"] is False


def test_unavailable_signer_fails_closed_and_returns_claim(tmp_path, monkeypatch):
    monkeypatch.setenv("WINVAL_RESULT_KEY", str(tmp_path / "missing"))
    with pytest.raises(FileNotFoundError):
        Worker(None, tmp_path, "key", "127.0.0.1", 1234)
    # A failure during actual signing must still return a terminal failure.
    monkeypatch.setattr("winval_blastbox.receipt.load_key", lambda: object())
    store = SqlJobStore(f"sqlite:///{tmp_path}/local.db")
    job = Job.new(engine="authenticode", filename="file")
    job.input_sha256 = "a"*64
    store.create(job)
    local = store.claim_next(engine="authenticode")
    store.update_if_status(job.job_id, JobStatus.RUNNING, expect_claim_id=local.claim_id,
                           status=JobStatus.DONE, result_summary={"status": "NotSigned"})
    worker = Worker(store, tmp_path, "key", "127.0.0.1", 1234)
    replies = []

    def request(path, claim=None, body=None):
        if path == "/claim":
            return dict(job_id=job.job_id, filename="file", claim="proof", sha256=job.input_sha256)
        replies.append(json.loads(body))

    worker.request = request
    worker.tick()
    assert replies == [dict(status="failed", summary={}, sha256=job.input_sha256)]
