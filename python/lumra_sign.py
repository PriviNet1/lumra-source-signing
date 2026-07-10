"""Canonical JSON + source signing for Lumra, the reference implementation.

This MUST agree byte-for-byte with the Lumra backend's canonicalization
(app/proof/canonicalize.py). Any divergence and the source signature will not
verify, and the event lands as "unbound" instead of source-signed. The rules:

  - UTF-8 output
  - sorted keys at every level
  - no insignificant whitespace  -> separators=(",", ":")
  - ensure_ascii=False           -> unicode preserved as UTF-8 bytes (NOT \\uXXXX)
  - datetimes converted to ISO-8601 strings before hashing

Signing: the source signs the SHA-256 hex of the canonical payload, and sends
that hex as incoming_proof.signed_payload_hash together with the signature.
"""

from __future__ import annotations

import hashlib
import json
from datetime import date, datetime
from typing import Any

from nacl import signing


def _default(o: Any) -> Any:
    if isinstance(o, (datetime, date)):
        return o.isoformat()
    raise TypeError(
        f"Object of type {type(o).__name__} is not canonical-JSON serializable. "
        "Convert it to a primitive before signing."
    )


def canonicalize_json(obj: Any) -> bytes:
    """Canonical UTF-8 bytes for obj. Identical inputs -> identical bytes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=_default,
    ).encode("utf-8")


def payload_digest(payload: dict) -> str:
    """The SHA-256 hex a source signs. This is exactly what Lumra reproduces
    from the transmitted payload to bind the signature to the record."""
    return hashlib.sha256(canonicalize_json(payload)).hexdigest()


def sign_payload(seed_hex: str, payload: dict) -> tuple[str, str]:
    """Return (signed_payload_hash, signature_hex) for this payload.

    seed_hex is the 32-byte ed25519 seed (as from generate_keypair). The
    returned digest and signature go into incoming_proof unchanged.
    """
    sk = signing.SigningKey(bytes.fromhex(seed_hex))
    digest = payload_digest(payload)
    signature = sk.sign(digest.encode("utf-8")).signature.hex()
    return digest, signature


def incoming_proof(seed_hex: str, payload: dict, *, key_id: str,
                   signer_type: str = "edge_device_key") -> dict:
    """Build the incoming_proof object Lumra expects."""
    digest, signature = sign_payload(seed_hex, payload)
    return {
        "signature": signature,
        "signer_type": signer_type,
        "key_id": key_id,
        "algorithm": "ed25519",
        "signed_payload_hash": digest,
    }


def generate_keypair() -> tuple[str, str]:
    """Return (seed_hex, public_key_hex). Store the seed as a secret; enroll
    the public key in the Lumra portal. The seed never leaves your machine."""
    sk = signing.SigningKey.generate()
    return sk.encode().hex(), sk.verify_key.encode().hex()
