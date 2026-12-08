"""Launch the ingress under uvicorn, with native TLS when it is configured.

    WINVAL_TLS_CERT   PEM certificate (chain) — both set: https; neither: plain http; one alone: refuse to start
    WINVAL_TLS_KEY    PEM private key

Listens on 0.0.0.0:8099 inside the container; compose decides which host address publishes it (WINVAL_BIND).

The API key is checked before uvicorn is started (the same rule ``winval_blastbox.ingress`` applies at import), so a
misconfigured container exits at once with the reason rather than binding a port it will never serve.

Run:  python -m winval_blastbox.serve
"""
from __future__ import annotations

import os
import sys

from .auth import AuthConfigError, load_api_key


def tls_files(env=None) -> tuple[str, str] | None:
    env = os.environ if env is None else env
    cert = (env.get("WINVAL_TLS_CERT") or "").strip()
    key = (env.get("WINVAL_TLS_KEY") or "").strip()
    if bool(cert) != bool(key):
        raise SystemExit("serve: set BOTH WINVAL_TLS_CERT and WINVAL_TLS_KEY for https, or neither for http")
    if not cert:
        return None
    for name, path in (("WINVAL_TLS_CERT", cert), ("WINVAL_TLS_KEY", key)):
        if not os.access(path, os.R_OK):
            raise SystemExit(f"serve: {name}={path!r} is not a readable file")
    return cert, key


def main() -> None:
    try:
        load_api_key()
    except AuthConfigError as e:
        raise SystemExit(f"serve: {e}") from None
    tls = tls_files()
    import uvicorn

    kwargs = {}
    if tls:
        kwargs = {"ssl_certfile": tls[0], "ssl_keyfile": tls[1]}
    print(f"serve: ingress on {'https' if tls else 'http'}", file=sys.stderr, flush=True)
    uvicorn.run("winval_blastbox.ingress:app", host="0.0.0.0", port=8099, server_header=False, **kwargs)


if __name__ == "__main__":
    main()
