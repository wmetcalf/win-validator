"""Worker proof for completed Windows validator results, independent of PE signing."""
import json
import os
from pathlib import Path


def load_key():
    path = os.environ.get("WINVAL_RESULT_KEY")
    if path is None:
        return None
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("expected Ed25519 validator key")
    return key


def sign_summary(job_id, digest, filename, params, summary, *, key=None):
    if key is None:
        key = load_key()
    if key is None:
        return summary
    if "validator_receipt" in summary:
        raise ValueError("unexpected nested validator receipt")
    # Normalize older pool rows before signing, never on the read path.
    verdict = summary.get("verdict")
    if verdict and not summary.get("status"):
        from .revocation import verdict_revocation, verdict_status
        summary = dict(summary, status=verdict_status(verdict),
                       myatg_status=verdict.get("status"), revocation=verdict_revocation(verdict))
    payload = ["win-validator/authenticode/v1", job_id, digest, filename, params or {}, "done", summary]
    wire = json.dumps(payload, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()
    return {**summary, "validator_receipt": key.sign(wire).hex()}
