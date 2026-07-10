'use strict';
/*
 * Lumra source signing for Node.js, the reference JS implementation.
 *
 * Canonicalization MUST agree byte-for-byte with the Lumra backend
 * (Python app/proof/canonicalize.py): sorted keys at every level, compact
 * separators, and unicode emitted as UTF-8 (not \\uXXXX). The source signs
 * the SHA-256 hex of the canonical payload and sends that hex as
 * incoming_proof.signed_payload_hash together with the signature.
 *
 * Zero dependencies: Node's built-in `crypto` provides Ed25519, and its keys
 * are the same RFC 8032 keys PyNaCl produces from the same 32-byte seed, so a
 * public key enrolled from either language interoperates.
 *
 * Number caveat: JSON has one number type. Keep integers within the IEEE-754
 * safe range and avoid exotic floats; for high-precision decimals (money,
 * fine-grained coordinates) send strings, so the source and Lumra agree on the
 * exact bytes.
 */

const crypto = require('crypto');

const _PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function _privateKeyFromSeed(seedHex) {
  const seed = Buffer.from(seedHex, 'hex');
  if (seed.length !== 32) throw new Error('seed must be 32 bytes (64 hex chars)');
  const pkcs8 = Buffer.concat([_PKCS8_ED25519_PREFIX, seed]);
  return crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
}

// Canonical JSON string, matching Python json.dumps(sort_keys=True,
// separators=(',',':'), ensure_ascii=False).
function canonicalString(v) {
  if (v === null) return 'null';
  const t = typeof v;
  if (t === 'number') {
    if (!Number.isFinite(v)) throw new Error('non-finite numbers are not allowed');
    return JSON.stringify(v);
  }
  if (t === 'boolean') return v ? 'true' : 'false';
  if (t === 'string') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(canonicalString).join(',') + ']';
  if (t === 'object') {
    const keys = Object.keys(v).sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalString(v[k])).join(',') + '}';
  }
  throw new Error('unsupported value type: ' + t);
}

function payloadDigest(payload) {
  return crypto.createHash('sha256').update(Buffer.from(canonicalString(payload), 'utf8')).digest('hex');
}

function signPayload(seedHex, payload) {
  const digest = payloadDigest(payload);
  const priv = _privateKeyFromSeed(seedHex);
  const signature = crypto.sign(null, Buffer.from(digest, 'utf8'), priv).toString('hex');
  return { signed_payload_hash: digest, signature };
}

function incomingProof(seedHex, payload, keyId, signerType = 'edge_device_key') {
  const { signed_payload_hash, signature } = signPayload(seedHex, payload);
  return { signature, signer_type: signerType, key_id: keyId, algorithm: 'ed25519', signed_payload_hash };
}

function publicKeyHex(seedHex) {
  const spki = crypto.createPublicKey(_privateKeyFromSeed(seedHex)).export({ format: 'der', type: 'spki' });
  return spki.subarray(spki.length - 32).toString('hex');
}

function generateKeypair() {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
  return {
    seed_hex: pkcs8.subarray(pkcs8.length - 32).toString('hex'),
    public_key_hex: crypto.createPublicKey(privateKey).export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex'),
  };
}

module.exports = { canonicalString, payloadDigest, signPayload, incomingProof, publicKeyHex, generateKeypair };
