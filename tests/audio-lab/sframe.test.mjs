import assert from 'node:assert/strict';
import { context } from '../../src/network/sframe/sframe.mjs';
const hex = (s) => Buffer.from(s, 'hex');
// RFC 9605 Appendix, AES_256_GCM_SHA512_128
const base = hex('000102030405060708090a0b0c0d0e0f');
const meta = hex('4945544620534672616d65205747');
const packet = hex('990123456794f509d36e9beacb0e261d99c7d1e972f1fed787d4049f17ca21353c1cc24d56ceabced279');
const open = await context(base, 0x123, 'decrypt');
assert.deepEqual(Buffer.from(await open(packet, meta)), hex('64726166742d696574662d736672616d652d656e63'));
assert.equal(await open(packet, meta), null);
const seal = await context(base, 1, 'encrypt');
const receive = await context(base, 1, 'decrypt');
const wrong = await context(new Uint8Array(32), 1, 'decrypt');
const other = await context(base, 2, 'decrypt');
let held;
for (let n = 0; n < 300; n++) {
    const p = await seal(base);
    if (n === 4) {
        held = p;
        continue;
    }
    const bad = new Uint8Array(p.slice(0));
    bad[bad.length - 1] ^= 1;
    for (const invalid of [bad, base, new Uint8Array(), bad.slice(0, 8)])
        assert.equal(await receive(invalid), null);
    assert.equal(await wrong(p), null);
    assert.equal(await other(p), null);
    assert.deepEqual(Buffer.from(await receive(p)), base);
    assert.equal(await receive(p), null);
}
assert.equal(await receive(held), null);
console.log('SFrame vector, corruption, key mismatch, replay, counter boundaries OK');
