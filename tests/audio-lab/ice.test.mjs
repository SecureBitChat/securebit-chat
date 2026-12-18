import assert from 'node:assert/strict';
import { labIce } from './ice.mjs';

const valid = { username: '4102444800:test', credential: 'test', urls: ['turn:turn.securebit.chat:3478'] };
function mock(server) {
    return async (path, options) => {
        assert.equal(path, '/api/turn-credentials');
        assert.equal(options.redirect, 'error');
        assert.equal(options.method, 'POST');
        return { ok: true, json: async () => ({ iceServers: [server] }) };
    };
}
const direct = await labIce('stun', () => assert.fail('Unexpected credential request'));
assert(direct.iceServers[0].urls.every(url => url.startsWith('stun:')));
const config = await labIce('relay', mock(valid));
assert.equal(config.iceTransportPolicy, 'relay');
assert.deepEqual(config.iceServers, [valid]);
await assert.rejects(labIce(undefined), /Unknown ICE policy/);
await assert.rejects(labIce('relay', async () => ({ ok: false })), /TURN unavailable/);
for (const invalid of [null, { ...valid, username: '1:test' }, { ...valid, urls: ['turn:other.invalid'] }])
    await assert.rejects(labIce('relay', mock(invalid)), /Invalid relay/);
console.log('TURN policy, expiry, endpoint failure and relay allowlist OK');
