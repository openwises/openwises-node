#!/usr/bin/env python3
"""Generate a deterministic WebAuthn replay fixture for the Go
internal/passkey tests: a software P-256 authenticator's registration
(attestation "none") and assertion, in the exact wire shapes the
Python passkeys.py flow exchanges. Run with the website test env:
PYTHONPATH=/tmp/ideps python3 gen_passkey_fixture.py <out.json>
"""
import base64
import hashlib
import json
import sys

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

RP_ID = "openwises.com"
ORIGIN = "https://openwises.com"
USER_ID = 42
USERNAME = "fixture@example.com"
HANDLE = b"user:42"


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def main() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    numbers = key.public_key().public_numbers()
    x = numbers.x.to_bytes(32, "big")
    y = numbers.y.to_bytes(32, "big")
    cred_id = hashlib.sha256(b"fixture-credential").digest()
    cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: x, -3: y})
    rp_hash = hashlib.sha256(RP_ID.encode()).digest()

    challenge_reg = hashlib.sha256(b"fixture-challenge-register").digest()
    cdj_reg = json.dumps(
        {"type": "webauthn.create", "challenge": b64(challenge_reg),
         "origin": ORIGIN, "crossOrigin": False},
        separators=(",", ":"),
    ).encode()
    auth_reg = (
        rp_hash + bytes([0x45]) + (0).to_bytes(4, "big") + bytes(16)
        + len(cred_id).to_bytes(2, "big") + cred_id + cose
    )
    att_obj = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_reg})
    registration = {
        "id": b64(cred_id), "rawId": b64(cred_id), "type": "public-key",
        "response": {"clientDataJSON": b64(cdj_reg),
                     "attestationObject": b64(att_obj)},
        "clientExtensionResults": {},
    }

    challenge_login = hashlib.sha256(b"fixture-challenge-login").digest()
    cdj_login = json.dumps(
        {"type": "webauthn.get", "challenge": b64(challenge_login),
         "origin": ORIGIN, "crossOrigin": False},
        separators=(",", ":"),
    ).encode()
    auth_login = rp_hash + bytes([0x05]) + (7).to_bytes(4, "big")
    signed = auth_login + hashlib.sha256(cdj_login).digest()
    signature = key.sign(signed, ec.ECDSA(hashes.SHA256()))

    def assertion(sig: bytes) -> dict:
        return {
            "id": b64(cred_id), "rawId": b64(cred_id), "type": "public-key",
            "response": {"clientDataJSON": b64(cdj_login),
                         "authenticatorData": b64(auth_login),
                         "signature": b64(sig),
                         "userHandle": b64(HANDLE)},
            "clientExtensionResults": {},
        }

    bad_sig = bytes([signature[0] ^ 0xFF]) + signature[1:]
    fixture = {
        "rp_id": RP_ID, "origin": ORIGIN, "user_id": USER_ID,
        "username": USERNAME,
        "credential_id_hex": cred_id.hex(),
        "cose_public_key_hex": cose.hex(),
        "challenge_register_b64": b64(challenge_reg),
        "challenge_login_b64": b64(challenge_login),
        "registration_response": registration,
        "assertion_response": assertion(signature),
        "assertion_response_bad_signature": assertion(bad_sig),
    }
    with open(sys.argv[1], "w", encoding="utf-8") as handle:
        json.dump(fixture, handle, indent=1)
    print("fixture written", sys.argv[1])


if __name__ == "__main__":
    main()
