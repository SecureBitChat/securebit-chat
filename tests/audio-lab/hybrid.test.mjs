import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
globalThis.window = { document: {} };
globalThis.document = { dispatchEvent() {} };
const { Session } = await import('./session.mjs');
const fixture = JSON.parse(readFileSync(new URL('../fixtures/sdp-chrome.json', import.meta.url))).turn_all;

async function pair(legacy = false) {
    const make = async (sdp) => {
        const frames = [];
        const peer = await Session.create(
            { localDescription: { sdp }, async setRemoteDescription() {} },
            { send: (msg) => frames.push(JSON.parse(msg)) },
            () => {
                throw Error('handshake aborted');
            },
        );
        peer.frames = frames;
        return peer;
    };
    const a = await make(fixture.offer),
        b = await make(fixture.answer);
    try {
        await b.adopt(await a.describe(true), false);
        await a.adopt(await b.describe(false), true);
        for (const p of [a, b]) await p._runSbq2KeyExchange();
        if (legacy) {
            delete b.frames[0].pq;
            await assert.rejects(a.handshake(b.frames.shift()), /refused/);
            assert.equal(a.isRatchetActive(), false);
            assert.throws(() => a.requireHybrid());
            a.dispose();
            b.dispose();
            return;
        }
        for (let i = 0; i < 10 && (a.frames.length || b.frames.length); i++) {
            if (a.frames.length) await b.handshake(a.frames.shift());
            if (b.frames.length) await a.handshake(b.frames.shift());
        }
        for (const p of [a, b]) p.requireHybrid();
        assert.equal(a.verificationCode, b.verificationCode);
        assert.throws(() => b.confirm('invalid'));
        a.confirm(b.verificationCode);
        await a.send('confirm');
        await b.receive(a.frames.shift());
        b.confirm(a.verificationCode);
        await b.send('confirm');
        await a.receive(b.frames.shift());
        return [a, b];
    } catch (e) {
        a.dispose();
        b.dispose();
        throw e;
    }
}
await pair(true);
const [a, b] = await pair();
const id = crypto.randomUUID();
const derive = (p, kid = 1, call = id) => p.mediaBase(new Uint8Array(32).fill(23), call, kid);
const key = await derive(a);
assert.deepEqual(key, await derive(b));
assert.notDeepEqual(key, await derive(a, 2));
assert.notDeepEqual(key, await derive(a, 1, crypto.randomUUID()));
await a.send('invite', { id });
const late = a.frames.shift();
a.dispose();
b.dispose();
await assert.rejects(derive(a));
await pair(true); // A broken call cannot be resumed with a classical peer.
const [c, d] = await pair();
assert.notDeepEqual(key, await derive(c));
await assert.rejects(d.receive(late));
c.dispose();
d.dispose();
console.log('Strict hybrid, SAS, restart, media separation and stale signaling OK');
