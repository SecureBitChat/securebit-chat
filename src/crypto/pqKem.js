// Post-quantum half of the SBQ2 handshake: ML-KEM-1024 (FIPS 203).
//
// The threat this answers is "record now, decrypt later". Everything the
// session encrypts is reachable from one ECDH P-384 shared secret, and a
// recording of the handshake is enough for anyone who can later run Shor's
// algorithm to recover it. Mixing an ML-KEM shared secret into the same key
// schedule means the recording alone no longer opens anything: the session
// stays confidential as long as EITHER P-384 or ML-KEM holds.
//
// Shape of the exchange, added on top of the classical one:
//
//   1. Each side generates an ML-KEM-1024 key pair per session and sends the
//      encapsulation key next to its key blob (field `pq` of the key_blob frame).
//   2. Once a side has the peer's encapsulation key it encapsulates to it and
//      sends the ciphertext in a `key_kem` frame.
//   3. Each side decapsulates the ciphertext addressed to it. Both now hold two
//      32-byte secrets: the one the offerer encapsulated, and the one the
//      answerer did.
//
// Both sides encapsulate, rather than one, because the answer descriptor's
// commitment is fixed before the offerer's key exists; a one-way KEM would leave
// the answerer's half outside everything the two sides agreed on up front. With
// two encapsulations each side contributes randomness the other cannot steer.
//
// The encapsulation keys and ciphertexts are NOT inside the descriptor
// commitment. Putting them there would change the key blob format, and every
// client released before this one rejects an unknown blob version outright —
// a new invitation could no longer reach an old app. They are instead bound the
// way everything after the commitment is: they travel inside the DTLS channel
// the user authenticated by scanning the code, they are appended to the
// transcript, the transcript is signed by both identity keys, and the safety
// code is salted with it. Changing any of them changes the digits.
//
// Scope, stated plainly: this protects recorded traffic against a future
// quantum computer. It does not stop an attacker who already has one during the
// handshake — that needs post-quantum signatures, and the identity keys are
// still ECDSA P-384.
//
// Secret keys here are raw bytes. Web Crypto has no ML-KEM, so there is no
// non-extractable handle to hide them behind; they are overwritten as soon as
// decapsulation is done.

import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

export const PQ_KEM = Object.freeze({
    // Wire version of the `pq` object and the transcript extension. A peer
    // advertising any other version is treated as not supporting PQ.
    VERSION: 1,
    ALG: 'ML-KEM-1024',
    EK_BYTES: 1568,
    CT_BYTES: 1568,
    SS_BYTES: 32,
});

class PqKemError extends Error {
    constructor(message, code = 'pq_kem') {
        super(message);
        this.name = 'PqKemError';
        this.code = code;
    }
}
const fail = (msg, code) => { throw new PqKemError(msg, code); };

const wipe = (b) => { try { if (b) b.fill(0); } catch (_) { /* not ours to wipe */ } };

/** Fresh key pair for one session. `seed` (64 bytes) exists for test vectors only. */
export function generateKemKeyPair(seed) {
    const { publicKey, secretKey } = seed ? ml_kem1024.keygen(seed) : ml_kem1024.keygen();
    return { encapsulationKey: publicKey, decapsulationKey: secretKey };
}

/**
 * Encapsulate to the peer's key. The FIPS 203 input check (length and modulus)
 * runs inside the library; a key that fails it is malformed input, not a reason
 * to fall back to a classical session.
 */
export function encapsulate(peerEncapsulationKey, testRandomness) {
    if (!(peerEncapsulationKey instanceof Uint8Array) || peerEncapsulationKey.length !== PQ_KEM.EK_BYTES) {
        fail('ML-KEM encapsulation key has the wrong length', 'pq_bad_key');
    }
    try {
        const { cipherText, sharedSecret } = testRandomness
            ? ml_kem1024.encapsulate(peerEncapsulationKey, testRandomness)
            : ml_kem1024.encapsulate(peerEncapsulationKey);
        return { ciphertext: cipherText, sharedSecret };
    } catch (_) {
        fail('ML-KEM encapsulation key is not a valid FIPS 203 key', 'pq_bad_key');
    }
}

/**
 * Decapsulate and wipe the secret key. ML-KEM decapsulation never reports
 * failure — a tampered ciphertext yields an unrelated secret (implicit
 * rejection), which then makes the transcript proof and the safety code fail.
 */
export function decapsulate(ciphertext, decapsulationKey) {
    if (!(ciphertext instanceof Uint8Array) || ciphertext.length !== PQ_KEM.CT_BYTES) {
        fail('ML-KEM ciphertext has the wrong length', 'pq_bad_ciphertext');
    }
    try {
        return ml_kem1024.decapsulate(ciphertext, decapsulationKey);
    } finally {
        wipe(decapsulationKey);
    }
}

const enc = new TextEncoder();
const lp = (b) => {
    const out = new Uint8Array(4 + b.length);
    new DataView(out.buffer).setUint32(0, b.length);
    out.set(b, 4);
    return out;
};

/**
 * The classical transcript with the post-quantum exchange appended.
 *
 * Everything is ordered by ROLE — the offerer's key, the answerer's key, the
 * ciphertext the offerer produced, the one the answerer produced — so both sides
 * hash identical bytes. Each field is length-prefixed like the rest of the
 * transcript, and the label keeps a PQ transcript from ever equalling a
 * classical one.
 */
export function extendTranscriptPq(transcript, { offerEk, answerEk, offerCt, answerCt }) {
    for (const [name, v] of Object.entries({ transcript, offerEk, answerEk, offerCt, answerCt })) {
        if (!(v instanceof Uint8Array) || v.length === 0) fail(`PQ transcript component ${name} is missing`);
    }
    const parts = [transcript, enc.encode('sbq2/pq/v1\0'),
        lp(offerEk), lp(answerEk), lp(offerCt), lp(answerCt)];
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
}

/**
 * HKDF input for a hybrid session: ECDH ‖ secret the offerer encapsulated ‖
 * secret the answerer encapsulated. Concatenation is the combiner TLS 1.3 and
 * X-Wing use; it is sound here because the HKDF salt is a hash of a transcript
 * that already contains both encapsulation keys and both ciphertexts.
 */
export function hybridIkm(ecdhSecret, offerSecret, answerSecret) {
    if (!(ecdhSecret instanceof Uint8Array) || ecdhSecret.length !== 32) fail('ECDH secret must be 32 bytes');
    for (const s of [offerSecret, answerSecret]) {
        if (!(s instanceof Uint8Array) || s.length !== PQ_KEM.SS_BYTES) fail('ML-KEM secret must be 32 bytes');
    }
    const out = new Uint8Array(32 + 2 * PQ_KEM.SS_BYTES);
    out.set(ecdhSecret, 0);
    out.set(offerSecret, 32);
    out.set(answerSecret, 32 + PQ_KEM.SS_BYTES);
    return out;
}

/**
 * Read the `pq` field of a peer's key_blob frame. Absence, or a version we do not
 * speak, means the peer is classical; a field that claims our version but is
 * malformed is an error, because only a broken or hostile peer sends that.
 */
export function parsePeerPqField(field, base64ToBytes) {
    if (field === undefined || field === null) return null;
    if (typeof field !== 'object' || field.v !== PQ_KEM.VERSION) return null;
    if (typeof field.ek !== 'string') fail('PQ field carries no encapsulation key', 'pq_bad_key');
    const ek = base64ToBytes(field.ek);
    if (ek.length !== PQ_KEM.EK_BYTES) fail('ML-KEM encapsulation key has the wrong length', 'pq_bad_key');
    return ek;
}

export { PqKemError, wipe as wipePqSecret };
