// Signed EventBus payloads: the browser's persistent wallet key
// (derived from a WebAuthn PRF secret by unlockWalletWithPasskey)
// certifies a short-lived ephemeral ML-DSA-65 keypair, and the
// ephemeral key signs each event. Envelopes are CBOR and are
// verified by the Rust broker before it appends to git.
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { encode as cborEncode, decode as cborDecode } from 'cbor-x';
import { TagValue } from '/grpc-vendor/src/events_pb.js';

const hexToBytesLocal = (hex) => Uint8Array.from(hex.match(/.{2}/g).map((b) => parseInt(b, 16)));

function tagsToPb(tags) {
  const parts = tags.map((tag) => TagValue.encode(tag));
  const total = parts.reduce((n, part) => n + 4 + part.length, 0);
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  let offset = 0;
  for (const part of parts) {
    view.setUint32(offset, part.length, false);
    offset += 4;
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function bytesEqual(a, b) {
  return a.length === b.length && a.every((value, i) => value === b[i]);
}

function toHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/// Fully verify a received EventBus event: publisher identity,
/// both ML-DSA signatures, certificate validity at the broker's
/// event timestamp, hash binding, and signed tag equality. This
/// intentionally mirrors the Rust broker check so subscribers do
/// not have to trust the broker for authorship or payload integrity.
export function verifySignedEvent(event) {
  const envelope = cborDecode(event.payload);
  const cert = cborDecode(envelope.cert_core);
  const core = cborDecode(envelope.event_core);
  if (cert.v !== 1 || core.v !== 1) throw new Error('unsupported signed event version');

  const walletAddress = sha3_256(cert.wallet_pubkey).slice(0, 20);
  if (!bytesEqual(walletAddress, cert.wallet_addr)) {
    throw new Error('wallet address does not match wallet pubkey');
  }
  const walletAddressHex = toHex(walletAddress);
  if (event.publisherId !== walletAddressHex) {
    throw new Error('publisher is not the signing wallet');
  }
  const eventTime = Number(event.timestampUnixMs || Date.now());
  const issued = Number(cert.issued_at_ms);
  const expires = Number(cert.expires_at_ms);
  if (issued > eventTime + 300000 || expires <= eventTime || expires > issued + 24 * 60 * 60 * 1000) {
    throw new Error('ephemeral certificate expired or validity window invalid');
  }
  if (!ml_dsa65.verify(envelope.cert_sig, envelope.cert_core, cert.wallet_pubkey)) {
    throw new Error('ephemeral certificate signature invalid');
  }
  if (!bytesEqual(sha256(envelope.cert_core), core.cert_sha256)) {
    throw new Error('event is not bound to this ephemeral certificate');
  }
  if (!ml_dsa65.verify(envelope.event_sig, envelope.event_core, cert.ephemeral_pubkey)) {
    throw new Error('event signature invalid');
  }
  if (!bytesEqual(tagsToPb(event.tags || []), core.tags_pb)) {
    throw new Error('signed tags do not match event tags');
  }
  return {
    payload: core.payload,
    clientSeq: Number(core.client_seq),
    walletAddress: walletAddressHex,
    verified: true,
  };
}

export function createEphemeralSigner(wallet, lifetimeMs = 3600000) {
  if (!wallet?.sign || !wallet?.publicKey || !wallet?.addressHex) {
    throw new Error('unlock the signing wallet before publishing');
  }
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const ephemeral = ml_dsa65.keygen(seed);
  const issuedAtMs = Date.now();
  const certCore = cborEncode({
    v: 1,
    wallet_addr: hexToBytesLocal(wallet.addressHex),
    wallet_pubkey: wallet.publicKey,
    ephemeral_pubkey: ephemeral.publicKey,
    issued_at_ms: BigInt(issuedAtMs),
    expires_at_ms: BigInt(issuedAtMs + lifetimeMs),
  });
  return {
    wallet,
    ephemeral,
    certCore,
    certSig: wallet.sign(certCore),
    certSha256: sha256(certCore),
    nextSeq: 1,
  };
}

export function signEventEnvelope(signer, tags, payload) {
  const clientSeq = signer.nextSeq;
  const eventCore = cborEncode({
    v: 1,
    cert_sha256: signer.certSha256,
    client_seq: BigInt(clientSeq),
    tags_pb: tagsToPb(tags),
    payload,
  });
  const eventSig = ml_dsa65.sign(eventCore, signer.ephemeral.secretKey);
  signer.nextSeq += 1;
  return cborEncode({
    cert_core: signer.certCore,
    cert_sig: signer.certSig,
    event_core: eventCore,
    event_sig: eventSig,
  });
}

export function decodeSignedEventPayload(bytes) {
  const envelope = cborDecode(bytes);
  const core = cborDecode(envelope.event_core);
  const cert = cborDecode(envelope.cert_core);
  return {
    payload: core.payload,
    clientSeq: Number(core.client_seq),
    walletAddress: [...cert.wallet_addr].map((b) => b.toString(16).padStart(2, '0')).join(''),
  };
}

/// Verify an operator-signed fleet index envelope ({core,
/// signature} CBOR, mirroring turn-dag-node's SignedIndex) and
/// return the parsed index. The pinned signer is the control-
/// plane operator; node entries inside still carry their own
/// descriptor pins and signed beacons.
export function verifySignedIndex(bytes, expectedSignerHex) {
  const envelope = cborDecode(bytes);
  const core = cborDecode(envelope.core);
  if (core.v !== 1) throw new Error('unsupported signed-index version');
  const signerAddress = sha3_256(core.signer_pubkey).slice(0, 20);
  if (!bytesEqual(signerAddress, core.signer)) {
    throw new Error('index signer address does not match pubkey');
  }
  const signerHex = toHex(signerAddress);
  if (expectedSignerHex && signerHex !== expectedSignerHex.toLowerCase()) {
    throw new Error('index signer is not the pinned signer');
  }
  if (!ml_dsa65.verify(envelope.signature, envelope.core, core.signer_pubkey)) {
    throw new Error('index signature invalid');
  }
  const index = JSON.parse(new TextDecoder().decode(core.index_json));
  return { index, signer: signerHex, verified: true };
}

/// Verify an operator-signed branch-head checkpoint. The pinned
/// signer address is the trust anchor; the checkpoint then pins
/// the exact branch head and sequence a replay must reach.
export function verifyBranchCheckpoint(bytes, expectedSignerHex) {
  const envelope = cborDecode(bytes);
  const core = cborDecode(envelope.core);
  if (core.v !== 1) throw new Error('unsupported checkpoint version');
  const signerAddress = sha3_256(core.signer_pubkey).slice(0, 20);
  if (!bytesEqual(signerAddress, core.signer)) {
    throw new Error('checkpoint signer address does not match pubkey');
  }
  const signerHex = toHex(signerAddress);
  if (expectedSignerHex && signerHex !== expectedSignerHex.toLowerCase()) {
    throw new Error('checkpoint signer is not the pinned signer');
  }
  if (!ml_dsa65.verify(envelope.signature, envelope.core, core.signer_pubkey)) {
    throw new Error('checkpoint signature invalid');
  }
  return {
    branch: core.branch,
    head: core.head,
    lastSeq: Number(core.last_seq),
    eventCount: Number(core.event_count),
    issuedAtMs: Number(core.issued_at_ms),
    signer: signerHex,
    verified: true,
  };
}
