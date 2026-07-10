"""End-to-end example: source-sign a The Things Network uplink and confirm Lumra
records it as source-signed.

Run:  LUMRA_API_KEY=pk_live_... python examples/ttn_source_sign.py

Steps: generate a keypair, enroll the public key, sign a TTN-shaped payload with
the `raw` adapter (which seals any JSON), send it, and print the signing status.
Uses only this repo's SDK plus `requests`.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))

import requests  # noqa: E402
from lumra_sign import generate_keypair, incoming_proof  # noqa: E402

BASE = os.environ.get("LUMRA_BASE", "https://api.privinet.net")
API_KEY = os.environ.get("LUMRA_API_KEY")
if not API_KEY:
    sys.exit("Set LUMRA_API_KEY (get one at https://api.privinet.net/signup).")

auth = {"Authorization": f"Bearer {API_KEY}"}

# 1. Keypair. Keep the seed secret; enroll the public key.
seed_hex, public_key_hex = generate_keypair()
key_id = "ttn-gateway-01"

# 2. Enroll the public key once.
r = requests.post(f"{BASE}/v1/portal/source-keys",
                  json={"key_id": key_id, "public_key_hex": public_key_hex,
                        "signer_type": "edge_device_key", "label": "TTN gateway"},
                  headers=auth, timeout=30)
print("enroll:", r.status_code)

# 3. A TTN uplink, signed and sent through the `raw` adapter (seals any JSON).
payload = {
    "end_device_ids": {"device_id": "reefer-8842", "dev_eui": "0011223344556677"},
    "received_at": "2026-07-09T14:00:00Z",
    "external_event_id": "ttn-example-1",
    "uplink_message": {"f_port": 2, "decoded_payload": {"temperature": 11.5}},
}
body = {"adapter": "raw", "payload": payload,
        "incoming_proof": incoming_proof(seed_hex, payload, key_id=key_id)}
r = requests.post(f"{BASE}/v1/events", json=body, headers=auth, timeout=60)
out = r.json()
print("ingest:", r.status_code)
print("  incoming_proof_status:", out.get("incoming_proof_status"))  # -> edge_signed_verified
print("  proof_status:", out.get("proof_status"))                    # -> platform_secondary_signature
print("  event_id:", out.get("event_id"))
