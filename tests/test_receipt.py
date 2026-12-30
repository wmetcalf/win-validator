import json
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
from winval_blastbox.receipt import sign_summary


def test_signature_and_configuration(monkeypatch, tmp_path):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "lab.pem"
    monkeypatch.delenv("WINVAL_RESULT_KEY", raising=False)
    original = {"verdict": {"status": "NotSigned"}}
    assert sign_summary("j", "a", "sample.exe", None, original) == original
    monkeypatch.setenv("WINVAL_RESULT_KEY", str(path))
    with pytest.raises(FileNotFoundError):
        sign_summary("j", "a", "sample.exe", None, original)
    path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    params = {"AUTHENTICODE_REV": "offline"}
    signed = sign_summary("j", "a", "sample.exe", params, original)
    with pytest.raises(ValueError):
        sign_summary("j", "a", "sample.exe", params, signed)
    sig = bytes.fromhex(signed.pop("validator_receipt"))
    assert signed == original
    parts = ["win-validator/authenticode/v1", "j", "a", "sample.exe", params, "done", original]
    key.public_key().verify(sig, json.dumps(parts, sort_keys=True, separators=(",", ":")).encode())
