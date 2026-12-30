"""Worker proof for completed Windows validator results, independent of PE signing."""
import json
import os
from pathlib import Path


def sign_summary(job_id, digest, filename, params, summary):
    path = os.environ.get("WINVAL_RESULT_KEY")
    if path is None:
        return summary
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if "validator_receipt" in summary:
        raise ValueError("unexpected nested validator receipt")
    key = load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("expected Ed25519 validator key")
    payload = ["win-validator/authenticode/v1", job_id, digest, filename, params or {}, "done", summary]
    wire = json.dumps(payload, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()
    return {**summary, "validator_receipt": key.sign(wire).hex()}
