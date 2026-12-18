// ML-KEM and the hybrid key schedule, pinned to fixed vectors.
//
// tests/fixtures/pq-vectors.json is shared with the Rust core (pq_kem.rs runs
// the same file), so a desktop or native client and this one either agree on
// every byte here or fail their own tests — before two users ever find out by
// reading each other different safety codes.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, hkdfSync } from 'node:crypto';

globalThis.window = { document: {} };
const { EnhancedSecureCryptoUtils } = await import('../src/crypto/EnhancedSecureCryptoUtils.js');
const {
    PQ_KEM, generateKemKeyPair, encapsulate, decapsulate, extendTranscriptPq, hybridIkm,
    parsePeerPqField, PqKemError,
} = await import('../src/crypto/pqKem.js');

const V = JSON.parse(readFileSync(new URL('./fixtures/pq-vectors.json', import.meta.url)));
const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (s) => new Uint8Array(Buffer.from(s, 'hex'));
const sha = (b) => createHash('sha256').update(b).digest('hex');

// ── ML-KEM-1024 against the fixed seeds ──────────────────────────────────────
const o = generateKemKeyPair(unhex(V.offer_seed));
const a = generateKemKeyPair(unhex(V.answer_seed));
assert.equal(o.encapsulationKey.length, PQ_KEM.EK_BYTES);
assert.equal(sha(o.encapsulationKey), V.offer_ek_sha256);
assert.equal(sha(a.encapsulationKey), V.answer_ek_sha256);

const byOffer = encapsulate(a.encapsulationKey, unhex(V.offer_m));
const byAnswer = encapsulate(o.encapsulationKey, unhex(V.answer_m));
assert.equal(sha(byOffer.ciphertext), V.ct_by_offer_sha256);
assert.equal(sha(byAnswer.ciphertext), V.ct_by_answer_sha256);
assert.equal(hex(byOffer.sharedSecret), V.ss_by_offer);
assert.equal(hex(byAnswer.sharedSecret), V.ss_by_answer);

const aDk = a.decapsulationKey;
assert.equal(hex(decapsulate(byOffer.ciphertext, aDk)), V.ss_by_offer);
assert.ok(aDk.every((b) => b === 0), 'decapsulate must wipe the secret key it was given');

// ── transcript extension and HKDF input ──────────────────────────────────────
const t = extendTranscriptPq(unhex(V.base_transcript), {
    offerEk: o.encapsulationKey, answerEk: a.encapsulationKey,
    offerCt: byOffer.ciphertext, answerCt: byAnswer.ciphertext,
});
assert.equal(sha(t), V.pq_transcript_sha256);
assert.equal(hex(hybridIkm(unhex(V.ecdh_secret), byOffer.sharedSecret, byAnswer.sharedSecret)), V.hybrid_ikm);

// ── deriveSharedKeys uses exactly ECDH ‖ offer ‖ answer ──────────────────────
// Real P-384 keys; the expected values are recomputed from the raw ECDH bits
// with plain HKDF, which is what the Rust core does.
{
    const gen = () => crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, false, ['deriveKey', 'deriveBits']);
    const x = await gen(), y = await gen();
    const salt = EnhancedSecureCryptoUtils.generateSalt();
    const pqSecrets = { offer: unhex(V.ss_by_offer), answer: unhex(V.ss_by_answer) };

    const k1 = await EnhancedSecureCryptoUtils.deriveSharedKeys(x.privateKey, y.publicKey, salt, { pqSecrets });
    const k2 = await EnhancedSecureCryptoUtils.deriveSharedKeys(y.privateKey, x.publicKey, salt, { pqSecrets });
    assert.equal(k1.fingerprint, k2.fingerprint);
    assert.equal(k1.postQuantum, true);

    const ecdh = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: y.publicKey }, x.privateKey, 256));
    const ikm = hybridIkm(ecdh, pqSecrets.offer, pqSecrets.answer);
    const root = Buffer.from(hkdfSync('sha256', ikm, new Uint8Array(salt), Buffer.from('double-ratchet-root-v1'), 32));
    assert.equal(hex(k1.ratchetRoot), root.toString('hex'), 'ratchet root must come from the hybrid input');
    const fpKey = Buffer.from(hkdfSync('sha256', ikm, new Uint8Array(salt), Buffer.from('fingerprint-generation-v4'), 32));
    const fp = [...createHash('sha384').update(fpKey).digest().subarray(0, 12)]
        .map((b) => b.toString(16).padStart(2, '0')).join(':');
    assert.equal(k1.fingerprint, fp);

    // And the classical path is untouched by the change.
    const c = await EnhancedSecureCryptoUtils.deriveSharedKeys(x.privateKey, y.publicKey, salt);
    assert.notEqual(c.fingerprint, k1.fingerprint);
    assert.equal(c.postQuantum, false);
    const cRoot = Buffer.from(hkdfSync('sha256', ecdh, new Uint8Array(salt), Buffer.from('double-ratchet-root-v1'), 32));
    assert.equal(hex(c.ratchetRoot), cRoot.toString('hex'));

    await assert.rejects(
        () => EnhancedSecureCryptoUtils.deriveSharedKeys(x.privateKey, y.publicKey, salt,
            { pqSecrets: { offer: new Uint8Array(31), answer: pqSecrets.answer } }),
        /32-byte/);
}

// ── input checks ─────────────────────────────────────────────────────────────
assert.throws(() => encapsulate(new Uint8Array(100)), PqKemError);
assert.throws(() => decapsulate(new Uint8Array(100), new Uint8Array(3168)), PqKemError);
const b64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
assert.equal(parsePeerPqField(undefined, b64), null);
assert.equal(parsePeerPqField({ v: 2, ek: 'AA' }, b64), null, 'an unknown version is "no PQ", not an error');
assert.throws(() => parsePeerPqField({ v: 1, ek: 'AAAA' }, b64), PqKemError);
assert.throws(() => parsePeerPqField({ v: 1 }, b64), PqKemError);
assert.equal(parsePeerPqField({ v: 1, ek: Buffer.from(o.encapsulationKey).toString('base64') }, b64).length, PQ_KEM.EK_BYTES);

console.log('pq-kem-vectors: all assertions passed');
