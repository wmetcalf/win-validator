"""Bearer-key authentication for the ingress — an ASGI wrapper that answers BEFORE the app reads a byte of the body.

    WINVAL_API_KEY_FILE      path to a file holding the key (preferred: a 0640 file in a read-only secret mount)
    WINVAL_API_KEY           the key itself (used only when WINVAL_API_KEY_FILE is unset or empty)
    WINVAL_INSECURE_NO_AUTH  "1" serves WITHOUT authentication when no key is configured — local development only

Rules (the contract the Loadout client relies on):

* ``WINVAL_API_KEY_FILE`` wins when both are set: a set-but-unreadable or empty file is a refusal to start, never a
  fall back to ``WINVAL_API_KEY`` (a broken secret mount must not silently swap the key in use).
* The key is stripped of surrounding whitespace, must be at least 32 characters, and must be visible ASCII
  (0x21-0x7e) — it travels in an HTTP header, so an inner space or control byte could never match.
* No key and no ``WINVAL_INSECURE_NO_AUTH=1`` → ``AuthConfigError`` at import: the ingress does not start.
* Every request except ``GET /healthz`` carries ``Authorization: Bearer <key>`` (scheme case-insensitive, exactly one
  Authorization header), compared with ``hmac.compare_digest``; anything else is a 401 with ``WWW-Authenticate: Bearer``.
"""
from __future__ import annotations

import hmac
import logging
import os
from collections.abc import Mapping

log = logging.getLogger("winval.auth")

MIN_KEY_LEN = 32
EXEMPT = frozenset({("GET", "/healthz")})   # the liveness probe only: it carries no job data


class AuthConfigError(RuntimeError):
    """The ingress has no usable key and was not told to run without one."""


def _check(key: str, source: str) -> str:
    key = key.strip()
    if len(key) < MIN_KEY_LEN:
        raise AuthConfigError(f"{source}: the API key is shorter than {MIN_KEY_LEN} characters")
    if not all(0x21 <= ord(c) <= 0x7E for c in key):
        raise AuthConfigError(f"{source}: the API key must be visible ASCII with no whitespace or control characters")
    return key


def load_api_key(env: Mapping[str, str] | None = None) -> str | None:
    """The configured key, or None when the operator explicitly opted out with WINVAL_INSECURE_NO_AUTH=1.

    Raises AuthConfigError for every other case without a usable key. Never includes the key in a message."""
    env = os.environ if env is None else env
    path = (env.get("WINVAL_API_KEY_FILE") or "").strip()
    if path:
        try:
            with open(path, encoding="ascii") as f:
                raw = f.read(4096)
        except (OSError, UnicodeDecodeError) as e:
            raise AuthConfigError(f"WINVAL_API_KEY_FILE={path!r} is not readable as an ASCII key file: {type(e).__name__}") from None
        return _check(raw, f"WINVAL_API_KEY_FILE={path!r}")
    raw = env.get("WINVAL_API_KEY") or ""
    if raw.strip():
        return _check(raw, "WINVAL_API_KEY")
    if (env.get("WINVAL_INSECURE_NO_AUTH") or "").strip() == "1":
        log.warning("!!! WINVAL_INSECURE_NO_AUTH=1: the ingress is serving WITHOUT AUTHENTICATION — anyone who can reach "
                    "the port can list jobs, read verdicts and submit files. Local development only. !!!")
        return None
    raise AuthConfigError("no API key configured: set WINVAL_API_KEY_FILE (or WINVAL_API_KEY) to a key of at least "
                          f"{MIN_KEY_LEN} characters, or WINVAL_INSECURE_NO_AUTH=1 for local development only")


def _authorized(scope, key: bytes) -> bool:
    values = [v for k, v in scope.get("headers") or [] if k == b"authorization"]
    if len(values) != 1:
        return False
    scheme, _, token = values[0].strip().partition(b" ")
    if scheme.lower() != b"bearer":
        return False
    return hmac.compare_digest(token.strip(), key)


class BearerAuth:
    """Outermost ASGI layer: decides from the request line + headers alone, so an unauthenticated POST /scan is
    answered without ``receive`` ever being called — nothing is read, parsed or spooled. ``key=None`` passes through."""

    def __init__(self, inner, key: str | None) -> None:
        self.inner = inner
        self.key = None if key is None else key.encode("ascii")

    async def __call__(self, scope, receive, send):
        if self.key is None or scope["type"] not in ("http", "websocket"):
            return await self.inner(scope, receive, send)
        if scope["type"] == "http" and (scope.get("method"), scope.get("path")) in EXEMPT:
            return await self.inner(scope, receive, send)
        if _authorized(scope, self.key):
            return await self.inner(scope, receive, send)
        if scope["type"] == "websocket":   # no websocket route exists; refuse the handshake all the same
            return await send({"type": "websocket.close", "code": 1008})
        body = b'{"detail":"missing or invalid bearer token"}'
        await send({"type": "http.response.start", "status": 401,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                                (b"www-authenticate", b"Bearer"), (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": body})
