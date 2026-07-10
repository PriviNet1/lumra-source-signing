# Lumra source-signing SDK

Sign events at the source, in-process, so [PriviNet Lumra](https://privinet.net)
records them as **source-signed** and anyone can verify them offline.

Two reference implementations, **byte-compatible** with each other and with the
Lumra backend: a public key enrolled once verifies signatures made by either.
Both canonicalize a payload identically (sorted keys, compact separators, UTF-8
with unicode preserved) and sign the SHA-256 of that canonical form.

- **Python:** [`python/lumra_sign.py`](python/lumra_sign.py). One dependency, `pynacl`.
- **Node.js:** [`node/lumra_sign.js`](node/lumra_sign.js). Zero dependencies (built-in `crypto`).

If you would rather not add code at all, run the [signing proxy](https://privinet.net/tools/lumra-signing-proxy.tar.gz)
in front of your existing feed instead. And if you just want sealed, verifiable
records without source signing yet, point your feed straight at
`POST /v1/ingest/raw` with a bearer header (no code, no signing) and add source
signing later.

## Source-signed in 10 minutes

**1. Generate a keypair.** Keep the seed secret; you will enroll only the public key.

```python
from lumra_sign import generate_keypair
seed_hex, public_key_hex = generate_keypair()   # store seed_hex as a secret
```

**2. Enroll the public key once** in the Lumra portal, with your API key:

```bash
curl -X POST https://api.privinet.net/v1/portal/source-keys \
  -H "Authorization: Bearer pk_live_your_key" \
  -H "Content-Type: application/json" \
  -d '{"key_id":"gateway-01","public_key_hex":"<public_key_hex>","signer_type":"edge_device_key"}'
```

**3. Sign each event and send it.** The signature covers the exact payload you send.

```python
from lumra_sign import incoming_proof
import requests

payload = {"external_event_id": "evt-1", "device_id": "gw1",
           "event_type": "geofence_exit", "lat": 33.9, "lng": -118.4,
           "timestamp": "2026-07-09T02:14:09Z"}
body = {"adapter": "metalert", "payload": payload,
        "incoming_proof": incoming_proof(seed_hex, payload, key_id="gateway-01")}
requests.post("https://api.privinet.net/v1/events", json=body,
              headers={"Authorization": "Bearer pk_live_your_key"})
# -> incoming_proof_status: edge_signed_verified   (source-signed)
```

Node.js is identical in shape; see [`node/lumra_sign.js`](node/lumra_sign.js) and
[`examples/`](examples). A runnable end-to-end example against a signup tenant is
[`examples/ttn_source_sign.py`](examples/ttn_source_sign.py).

## Two rules that keep signatures verifying

- **Sign exactly what you send.** `incoming_proof` covers the `payload` object. If
  you mutate the payload after signing, or something downstream rewrites it, Lumra
  correctly records the event as *unbound*, not source-signed. That is by design:
  a signature that does not cover the transmitted record is not treated as source
  signing.
- **Numbers and unicode.** JSON has one number type; keep integers in the IEEE-754
  safe range and send high-precision decimals (money, fine coordinates) as strings.
  Unicode is fine and handled identically in both languages (verified against the
  backend, including non-ASCII fields).

## What a source-signed record proves, and what it does not

It shows the event was signed by a key you control and that Lumra sealed that exact
payload unaltered. It does **not** vouch for whether the upstream system reported
the truth. Source signing narrows the dispute from "could this have been altered
after the fact" (answered) to "was the original capture accurate" (a question about
your signed record, not a claim Lumra is making).

Records from several vendors, each source-signed with its own key, can be bound into
one cross-vendor incident that anyone verifies offline: see the
[multi-source demo](https://privinet.net/coldchain.html).

## License

Apache-2.0. Copyright 2026 PriviNet Inc.
