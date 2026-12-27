// Hybrid post-quantum SBQ2 handshake, driven through the manager's own
// handshake methods with two peers wired back to back.
//
// What has to hold:
//   - two current clients agree on ML-KEM without being told to, and land on the
//     same safety code and the same key fingerprint;
//   - only after explicit opt-out, a current client and one that never sends the `pq` field agree on a
//     classical session, and no key_kem frame is ever sent to the older one;
//   - a key_kem that overtakes the peer's key_blob is held, not lost;
//   - a tampered ciphertext does not produce a working session;
//   - "require post-quantum" refuses a classical peer instead of falling back.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

globalThis.window = { document: {} };
globalThis.CustomEvent = class CustomEvent {
    constructor(type, init) { this.type = type; this.detail = init?.detail; }
};
globalThis.document = { dispatchEvent() {} };
const storage = new Map();
globalThis.localStorage = {
    getItem: (k) => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
    removeItem: (k) => storage.delete(k),
};

const { EnhancedSecureCryptoUtils } = await import('../src/crypto/EnhancedSecureCryptoUtils.js');
window.EnhancedSecureCryptoUtils = EnhancedSecureCryptoUtils;
const { EnhancedSecureWebRTCManager } = await import('../src/network/EnhancedSecureWebRTCManager.js');
const { TYPE, bindingTag } = await import('../src/network/descriptor/sbq2.js');
const { PQ_KEM } = await import('../src/crypto/pqKem.js');

const M = EnhancedSecureWebRTCManager;
const P = M.prototype;
const chrome = JSON.parse(readFileSync(new URL('./fixtures/sdp-chrome.json', import.meta.url)));
const digest = async (b) => new Uint8Array(await crypto.subtle.digest('SHA-256', b));

function makePeer(name, sdp) {
    const peer = Object.create(P);
    Object.assign(peer, {
        name,
        _sbq2: null,
        _handshakeMode: 'sbq2',
        securityFeatures: {},
        peerConnection: { localDescription: { sdp } },
        outbox: [],
        aborted: null,
        installed: null,
        verificationCode: null,
        dataChannel: { send: (msg) => peer.outbox.push(JSON.parse(msg)) },
        _secureLog(level, msg, data) {
            if (msg === 'SBQ2 handshake aborted') peer.aborted = data.code;
        },
        deliverMessageToUI() {},
        onStatusChange() {},
        disconnect() {},
        async _setEncryptionKeys(messageKey, macKey, metadataKey, fingerprint) {
            peer.installed = { fingerprint };
        },
        async _initializeRatchet(keys) { peer.ratchetRoot = Array.from(keys.ratchetRoot); },
        isRatchetActive: () => true,
        _setSASMaterialReady() {},
        _notifyVerificationReadyIfPossible() {},
        initiateVerification() {},
    });
    return peer;
}

/** Descriptors exchanged the way the UI does it, then both channels "open". */
async function connect({ offerFilter = (f) => f, answerFilter = (f) => f, reorder = false } = {}) {
    const A = makePeer('offer', chrome.turn_all.offer);
    const B = makePeer('answer', chrome.turn_all.answer);
    for (const p of [A, B]) {
        p.ecdhKeyPair = await EnhancedSecureCryptoUtils.generateECDHKeyPair();
        p.ecdsaKeyPair = await EnhancedSecureCryptoUtils.generateECDSAKeyPair();
    }
    const offer = await P._sbq2BuildDescriptor.call(A, TYPE.OFFER);
    B._sbq2AdoptRemoteDescriptor(offer.bytes, TYPE.OFFER);
    const answer = await P._sbq2BuildDescriptor.call(B, TYPE.ANSWER,
        { bindingTag: await bindingTag(digest, offer.bytes) });
    A._sbq2AdoptRemoteDescriptor(answer.bytes, TYPE.ANSWER);

    await A._runSbq2KeyExchange();
    await B._runSbq2KeyExchange();

    // Pump frames until both outboxes are empty. `reorder` delivers B's frames
    // newest-first, which puts B's key_kem ahead of its key_blob at A.
    for (let guard = 0; guard < 20 && (A.outbox.length || B.outbox.length); guard++) {
        const fromA = A.outbox.splice(0).map(offerFilter).filter(Boolean);
        let fromB = B.outbox.splice(0).map(answerFilter).filter(Boolean);
        if (reorder) fromB = fromB.reverse();
        for (const f of fromA) await B._sbq2HandleHandshakeFrame(f);
        for (const f of fromB) await A._sbq2HandleHandshakeFrame(f);
    }
    for (const p of [A, B]) { if (p._sbq2?.timer) clearTimeout(p._sbq2.timer); }
    return { A, B };
}

const withoutPq = (f) => { if (f.type === 'key_blob') { const { pq, ...rest } = f; return rest; } return f; };

// ── two current clients: hybrid, same code, same fingerprint ─────────────────
{
    const sent = [];
    const { A, B } = await connect({ offerFilter: (f) => (sent.push(f.type), f) });
    assert.equal(A.aborted, null, `offer side aborted: ${A.aborted}`);
    assert.equal(B.aborted, null, `answer side aborted: ${B.aborted}`);
    assert.deepEqual(sent, ['key_blob', 'key_kem', 'key_proof']);
    assert.equal(A.securityFeatures.hasPostQuantumKeyExchange, true);
    assert.equal(B.securityFeatures.hasPostQuantumKeyExchange, true);
    assert.match(A.verificationCode, /^\d{7}$/);
    assert.equal(A.verificationCode, B.verificationCode, 'both sides must read the same digits');
    assert.equal(A.installed.fingerprint, B.installed.fingerprint);
    assert.deepEqual(A.ratchetRoot, B.ratchetRoot, 'the ratchet must start from the same hybrid root');
    assert.equal(A._sbq2.kemPair.decapsulationKey.every((b) => b === 0), true,
        'the ML-KEM secret key must be wiped after use');
    assert.equal(A._sbq2.localSecret, null);
}

// New installs, old preferences, corrupt values and unavailable storage require ML-KEM.
{
    const key = M.PQ_REQUIRED_PREF_KEY;
    assert.equal(M.isPostQuantumRequired(), true);
    for (const value of ['1', '', 'false', 'unknown']) {
        storage.set(key, value);
        assert.equal(M.isPostQuantumRequired(), true);
    }
    storage.clear();
    const saved = globalThis.localStorage;
    try {
        delete globalThis.localStorage;
        assert.equal(M.isPostQuantumRequired(), true);
    } finally { globalThis.localStorage = saved; }
    const peer = makePeer('legacy', chrome.turn_all.offer);
    peer._handshakeMode = null;
    await assert.rejects(peer.createSecureAnswer({ t:'offer' }), /SBQ2/);
    await assert.rejects(peer.handleSecureAnswer({ t:'answer' }), /SBQ2/);
    assert.throws(() => peer._latchHandshakeMode('sb1'), /ML-KEM/);
    for (const strip of [withoutPq, f => f.type === 'key_blob' ? {...f, pq:{v:99}} : f]) {
        const {A,B} = await connect({offerFilter:strip, answerFilter:strip});
        for (const p of [A,B]) {
            assert.equal(p.aborted,'pq_required');
            assert.equal(p.installed,null);
        }
    }
    const {A} = await connect({offerFilter: f => {M.setPostQuantumRequired(false);return withoutPq(f);}, answerFilter:withoutPq});
    assert.equal(A.aborted,'pq_required', 'changing settings cannot relax a pending handshake');
    storage.clear();
    // A fresh session after a successful hybrid exchange must not silently
    // switch to a classical peer when a previous connection is gone.
    const first = await connect();
    assert.equal(first.A.securityFeatures.hasPostQuantumKeyExchange,true);
    const next = await connect({answerFilter:withoutPq, offerFilter:withoutPq});
    assert.equal(next.A.aborted,'pq_required');
    assert.equal(next.B.aborted,'pq_required');
    assert.equal(next.A.installed,null);
    assert.equal(next.B.installed,null);
}

M.setPostQuantumRequired(false);
assert.equal(M.isPostQuantumRequired(), false);
// ── current client and one that predates ML-KEM: classical, nothing extra sent
{
    const toOld = [];
    const { A, B } = await connect({
        // An older client neither sends `pq` nor reads it.
        answerFilter: withoutPq,
        offerFilter: (f) => (toOld.push(f.type), withoutPq(f)),
    });
    assert.equal(A.aborted, null);
    assert.equal(B.aborted, null);
    assert.deepEqual(toOld, ['key_blob', 'key_proof'], 'an older peer must never receive key_kem');
    assert.equal(A.securityFeatures.hasPostQuantumKeyExchange, false);
    assert.equal(B.securityFeatures.hasPostQuantumKeyExchange, false);
    assert.equal(A.verificationCode, B.verificationCode);
}

// ── a key_kem that overtakes the key_blob is held until the blob is read ─────
{
    const { A, B } = await connect({ reorder: true });
    assert.equal(A.aborted, null, `reordered frames aborted the handshake: ${A.aborted}`);
    assert.equal(B.aborted, null);
    assert.equal(A.securityFeatures.hasPostQuantumKeyExchange, true);
    assert.equal(A.verificationCode, B.verificationCode);
}

// ── a tampered ciphertext must not yield a session ───────────────────────────
{
    const { A, B } = await connect({
        offerFilter: (f) => {
            if (f.type !== 'key_kem') return f;
            const ct = Buffer.from(f.ct, 'base64');
            ct[100] ^= 1;
            return { ...f, ct: ct.toString('base64') };
        },
    });
    assert.ok(A.aborted === 'bad_proof' || B.aborted === 'bad_proof',
        `expected the transcript proof to fail, got ${A.aborted} / ${B.aborted}`);
}

// ── malformed ML-KEM key from the peer is refused, not downgraded ────────────
{
    const { A, B } = await connect({
        offerFilter: (f) => {
            if (f.type !== 'key_blob') return f;
            const ek = Buffer.from(f.pq.ek, 'base64');
            ek.fill(0xff, 0, 2); // breaks the FIPS 203 modulus check
            return { ...f, pq: { ...f.pq, ek: ek.toString('base64') } };
        },
    });
    assert.equal(B.aborted, 'pq_bad_key');
    assert.notEqual(B.securityFeatures.hasPostQuantumKeyExchange, false,
        'a bad key must not quietly become a classical session');
}

// ── an unknown future `pq` version is treated as "no PQ", not an error ───────
{
    const { A, B } = await connect({
        // A future client that speaks only some later version, and so ignores ours.
        answerFilter: (f) => (f.type === 'key_blob' ? { ...f, pq: { v: 99, ek: 'AA' } } : f),
        offerFilter: withoutPq,
    });
    assert.equal(A.aborted, null);
    assert.equal(A.securityFeatures.hasPostQuantumKeyExchange, false);
    assert.equal(A.verificationCode, B.verificationCode);
}

// ── "require post-quantum" refuses a classical peer ──────────────────────────
{
    M.setPostQuantumRequired(true);
    try {
        const { A } = await connect({ answerFilter: withoutPq, offerFilter: withoutPq });
        assert.equal(A.aborted, 'pq_required');
        assert.equal(A.installed, null, 'no keys may be installed for a refused session');
    } finally {
        M.setPostQuantumRequired(false);
    }
    assert.equal(M.isPostQuantumRequired(), false);
}

// ── key_kem on a session that negotiated classical is refused ────────────────
{
    const { A } = await connect({ answerFilter: withoutPq, offerFilter: withoutPq });
    // A fresh, late key_kem after a classical agreement.
    const fake = { type: 'key_kem', v: PQ_KEM.VERSION, ct: Buffer.alloc(PQ_KEM.CT_BYTES).toString('base64') };
    await A._sbq2HandleHandshakeFrame(fake);
    assert.equal(A.aborted, 'unexpected_kem');
}

storage.clear();
assert.equal(M.isPostQuantumRequired(),true);
console.log('pq-hybrid-handshake: all assertions passed');
