"""Bearer-key authentication on the ingress (security audit C1) and the TLS launcher's configuration rule.

Requests are driven straight through the ASGI app the server would run (BearerAuth -> BodyCap -> FastAPI), so the
tests see exactly what uvicorn would send, and can tell whether the app ever asked for the request body."""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys

import pytest

from conftest import REPO, TEST_API_KEY, _KNOB_PREFIXES, import_ingress

from winval_blastbox.auth import MIN_KEY_LEN, AuthConfigError, BearerAuth, load_api_key
from winval_blastbox.serve import tls_files


def call(app, method, path, headers=(), body_chunks=(b"",)):
    """Run one request through an ASGI app; returns (status, headers dict, body, receive calls made)."""
    chunks = list(body_chunks)
    calls = {"receive": 0}
    sent = []

    async def receive():
        calls["receive"] += 1
        if chunks:
            c = chunks.pop(0)
            return {"type": "http.request", "body": c, "more_body": bool(chunks)}
        return {"type": "http.disconnect"}

    async def send(msg):
        sent.append(msg)

    path_only, _, qs = path.partition("?")
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
             "path": path_only, "raw_path": path_only.encode(), "query_string": qs.encode(), "root_path": "",
             "headers": [(k.lower().encode(), v.encode()) for k, v in headers], "client": ("127.0.0.1", 1),
             "server": ("127.0.0.1", 8099)}
    asyncio.run(app(scope, receive, send))
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return start["status"], {k.decode(): v.decode() for k, v in start["headers"]}, body, calls["receive"]


AUTH = ("Authorization", f"Bearer {TEST_API_KEY}")
PROTECTED = [("GET", "/v1/fleet/liveness"), ("GET", "/"), ("GET", "/jobs"), ("GET", "/jobs?limit=5"), ("POST", "/scan"), ("GET", "/scan/abc"),
             ("GET", "/cert/" + "a" * 64), ("GET", "/docs"), ("GET", "/openapi.json"), ("GET", "/nonexistent"),
             ("HEAD", "/healthz"), ("POST", "/healthz"), ("GET", "/healthz/")]


@pytest.fixture
def ingress(monkeypatch, tmp_path):
    from blastbox.host.jobs.memory import InMemoryJobStore
    mod = import_ingress(monkeypatch)
    monkeypatch.setattr(mod, "_store", InMemoryJobStore())
    monkeypatch.setattr(mod, "JOB_ROOT", tmp_path / "jobs")
    return mod


@pytest.mark.parametrize("method,path", PROTECTED)
@pytest.mark.parametrize("header", [None, "Bearer wrong-" + "x" * 40, f"Bearer {TEST_API_KEY}x", f"Bearer {TEST_API_KEY[:-1]}",
                                    f"Basic {TEST_API_KEY}", TEST_API_KEY, "Bearer", "Bearer "])
def test_protected_routes_refuse_a_missing_or_wrong_key(ingress, method, path, header):
    headers = [] if header is None else [("Authorization", header)]
    status, h, body, receives = call(ingress.app, method, path, headers)
    assert status == 401
    assert h["www-authenticate"] == "Bearer"
    assert json.loads(body) == {"detail": "missing or invalid bearer token"}
    assert receives == 0


def test_two_authorization_headers_are_refused(ingress):
    status, _, _, _ = call(ingress.app, "GET", "/jobs", [AUTH, ("Authorization", "Bearer other")])
    assert status == 401


def test_healthz_needs_no_key(ingress):
    status, _, body, _ = call(ingress.app, "GET", "/healthz")
    assert status == 200 and json.loads(body)["status"] == "ok"


def test_authorized_jobs_and_scan_status(ingress):
    status, _, body, _ = call(ingress.app, "GET", "/jobs", [AUTH])
    assert status == 200 and json.loads(body) == {"jobs": []}
    status, _, _, _ = call(ingress.app, "GET", "/scan/nope", [("authorization", f"bearer {TEST_API_KEY}")])   # scheme is case-insensitive
    assert status == 404   # past auth: the route itself answered
    status, _, body, _ = call(ingress.app, "GET", "/", [AUTH])
    assert status == 200 and b"win-validator" in body


def test_authorized_scan_is_accepted(ingress):
    boundary = "XyZ"
    payload = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.exe\"\r\n"
               f"Content-Type: application/octet-stream\r\n\r\nMZ\r\n--{boundary}--\r\n").encode()
    status, _, body, _ = call(ingress.app, "POST", "/scan",
                              [AUTH, ("Content-Type", f"multipart/form-data; boundary={boundary}"),
                               ("Content-Length", str(len(payload)))], [payload])
    assert status == 202, body
    job = ingress._store.get(json.loads(body)["job_id"])
    assert job is not None and job.filename == "a.exe"


def test_unauthenticated_large_scan_is_refused_without_reading_the_body(ingress, tmp_path):
    # a body far past the cap, declared and streamed: the 401 comes from the headers alone, the body is never received
    # (so neither the cap nor the multipart parser spools a byte), and no job dir is created
    big = [b"\0" * (1 << 20)] * 64
    status, h, _, receives = call(ingress.app, "POST", "/scan",
                                  [("Content-Type", "multipart/form-data; boundary=XyZ"),
                                   ("Content-Length", str(len(big) << 20))], big)
    assert (status, receives) == (401, 0)
    assert h["www-authenticate"] == "Bearer"
    assert not (tmp_path / "jobs").exists()
    # chunked (no Content-Length): the same
    status, _, _, receives = call(ingress.app, "POST", "/scan", [("Transfer-Encoding", "chunked")], big)
    assert (status, receives) == (401, 0)


def test_websocket_is_refused_without_a_key():
    sent = []

    async def receive():
        return {"type": "websocket.connect"}

    async def send(m):
        sent.append(m)

    async def inner(scope, receive, send):  # pragma: no cover - must not run
        raise AssertionError("inner app reached")
    asyncio.run(BearerAuth(inner, TEST_API_KEY)({"type": "websocket", "path": "/", "headers": []}, receive, send))
    assert sent == [{"type": "websocket.close", "code": 1008}]


# --- configuration rule ---------------------------------------------------------------------------------------------

GOOD = "g" * MIN_KEY_LEN


def test_key_from_env_is_stripped():
    assert load_api_key({"WINVAL_API_KEY": f"  {GOOD}\n"}) == GOOD


def test_key_file_wins_over_env(tmp_path):
    f = tmp_path / "k"
    f.write_text(f"{'f' * 40}\n")
    assert load_api_key({"WINVAL_API_KEY_FILE": str(f), "WINVAL_API_KEY": GOOD}) == "f" * 40


def test_unreadable_key_file_never_falls_back_to_env(tmp_path):
    with pytest.raises(AuthConfigError, match="not readable"):
        load_api_key({"WINVAL_API_KEY_FILE": str(tmp_path / "missing"), "WINVAL_API_KEY": GOOD})
    empty = tmp_path / "empty"
    empty.write_text("\n")
    with pytest.raises(AuthConfigError, match="shorter"):
        load_api_key({"WINVAL_API_KEY_FILE": str(empty), "WINVAL_API_KEY": GOOD})


@pytest.mark.parametrize("bad", ["s" * (MIN_KEY_LEN - 1), "a b" + "c" * 40, "a\tb" + "c" * 40, "é" * 40])
def test_short_or_unusable_keys_are_refused(bad):
    with pytest.raises(AuthConfigError):
        load_api_key({"WINVAL_API_KEY": bad})


def test_error_messages_never_carry_the_key():
    secret = "SECRET" + "z" * 20   # too short: refused
    with pytest.raises(AuthConfigError) as e:
        load_api_key({"WINVAL_API_KEY": secret})
    assert secret not in str(e.value)


def test_no_key_refuses_and_only_an_exact_opt_out_allows_it():
    with pytest.raises(AuthConfigError, match="no API key"):
        load_api_key({})
    for v in ("0", "true", "yes", ""):
        with pytest.raises(AuthConfigError):
            load_api_key({"WINVAL_INSECURE_NO_AUTH": v})
    assert load_api_key({"WINVAL_INSECURE_NO_AUTH": "1"}) is None
    assert load_api_key({"WINVAL_INSECURE_NO_AUTH": "1", "WINVAL_API_KEY": GOOD}) == GOOD   # a key always wins


def _import_ingress_in_subprocess(env: dict[str, str], code: str = "import winval_blastbox.ingress") -> subprocess.CompletedProcess:
    full = {k: v for k, v in os.environ.items() if not k.startswith(_KNOB_PREFIXES)}
    full.update({"WINVAL_ENV_FILE": "/nonexistent", "WINVAL_JOB_ROOT": "/nonexistent-winval-jobs"}, **env)
    return subprocess.run([sys.executable, "-c", f"import sys; sys.path.insert(0, {str(REPO)!r})\n{code}"],
                          capture_output=True, text=True, env=full, timeout=120)


def test_ingress_refuses_to_start_without_a_key():
    proc = _import_ingress_in_subprocess({})
    assert proc.returncode != 0
    assert "AuthConfigError" in proc.stderr and "no API key configured" in proc.stderr


def test_insecure_opt_out_serves_without_auth_and_says_so_loudly():
    code = ("import asyncio, winval_blastbox.ingress as m\n"
            "sent = []\n"
            "async def rcv(): return {'type': 'http.request', 'body': b'', 'more_body': False}\n"
            "async def snd(x): sent.append(x)\n"
            "scope = {'type': 'http', 'asgi': {'version': '3.0'}, 'http_version': '1.1', 'method': 'GET', 'scheme': 'http',"
            " 'path': '/jobs', 'raw_path': b'/jobs', 'query_string': b'', 'root_path': '', 'headers': [],"
            " 'client': ('127.0.0.1', 1), 'server': ('127.0.0.1', 8099)}\n"
            "asyncio.run(m.app(scope, rcv, snd))\n"
            "print(sent[0]['status'])\n")
    proc = _import_ingress_in_subprocess({"WINVAL_INSECURE_NO_AUTH": "1"}, code)
    assert proc.returncode == 0, proc.stderr[-400:]
    assert proc.stdout.strip() == "200"
    assert "WITHOUT AUTHENTICATION" in proc.stderr


def test_serve_refuses_without_a_key():
    proc = _import_ingress_in_subprocess({}, "from winval_blastbox.serve import main; main()")
    assert proc.returncode != 0 and "no API key configured" in proc.stderr


# --- TLS launcher ---------------------------------------------------------------------------------------------------

def test_tls_needs_both_files_or_neither(tmp_path):
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    cert.write_text("c")
    key.write_text("k")
    assert tls_files({}) is None
    assert tls_files({"WINVAL_TLS_CERT": "", "WINVAL_TLS_KEY": " "}) is None   # compose passes unset as empty
    assert tls_files({"WINVAL_TLS_CERT": str(cert), "WINVAL_TLS_KEY": str(key)}) == (str(cert), str(key))
    with pytest.raises(SystemExit):
        tls_files({"WINVAL_TLS_CERT": str(cert)})
    with pytest.raises(SystemExit):
        tls_files({"WINVAL_TLS_KEY": str(key)})
    with pytest.raises(SystemExit, match="not a readable file"):
        tls_files({"WINVAL_TLS_CERT": str(cert), "WINVAL_TLS_KEY": str(tmp_path / "missing")})


def test_serve_passes_the_tls_files_to_uvicorn(monkeypatch, tmp_path):
    import uvicorn
    from winval_blastbox import serve
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    cert.write_text("c")
    key.write_text("k")
    seen = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: seen.update(app=app, **kw))
    monkeypatch.setenv("WINVAL_API_KEY", TEST_API_KEY)
    monkeypatch.setenv("WINVAL_TLS_CERT", str(cert))
    monkeypatch.setenv("WINVAL_TLS_KEY", str(key))
    serve.main()
    assert seen["app"] == "winval_blastbox.ingress:app"
    assert (seen["ssl_certfile"], seen["ssl_keyfile"], seen["host"], seen["port"]) == (str(cert), str(key), "0.0.0.0", 8099)
    monkeypatch.delenv("WINVAL_TLS_CERT")
    monkeypatch.delenv("WINVAL_TLS_KEY")
    seen.clear()
    serve.main()
    assert "ssl_certfile" not in seen


def test_compose_never_publishes_on_all_interfaces_by_default_and_holds_no_key():
    compose = (REPO / "deploy" / "docker-compose.yml").read_text()
    assert '"${WINVAL_BIND:-127.0.0.1}:8099:8099"' in compose
    assert '"8099:8099"' not in compose
    assert "WINVAL_API_KEY_FILE: /run/winval/api_key" in compose
    assert "WINVAL_API_KEY:" not in compose
    assert '"python", "-m", "winval_blastbox.serve"' in (REPO / "deploy" / "Dockerfile.ingress").read_text()
