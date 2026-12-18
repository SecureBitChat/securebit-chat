import assert from 'node:assert/strict';
import { issueLabRelay } from './cloudflare-turn.mjs';

const url = 'turns:turn.cloudflare.com:443?transport=tcp';
const entry = { username: 'test-user', credential: 'test-password', urls: [url] };
function mock(iceServers) {
    return async (target, options) => {
        assert.equal(target, 'https://rtc.live.cloudflare.com/v1/turn/keys/test/credentials/generate-ice-servers');
        assert.equal(options.redirect, 'error');
        assert.equal(options.headers.Authorization, 'Bearer dummy');
        assert.equal(JSON.parse(options.body).ttl, 300);
        return { ok: true, json: async () => ({ iceServers }) };
    };
}
const bad = 'turn:turn.cloudflare.com.invalid:3478?transport=udp';
const result = await issueLabRelay('test', 'dummy', mock([
    { urls: ['stun:stun.cloudflare.com:3478'] }, { ...entry, urls: [bad, url] },
]));
assert.deepEqual(result, { iceTransportPolicy: 'relay', iceServers: [entry] });
for (const servers of [[], null, [{ ...entry, urls: [bad] }], [{ ...entry, credential: '' }]]) {
    await assert.rejects(issueLabRelay('test', 'dummy', mock(servers)), /No Cloudflare relay/);
}
await assert.rejects(issueLabRelay('test', 'dummy', async () => ({ ok: false })), /Relay unavailable/);
await assert.rejects(issueLabRelay('../test', 'dummy', mock([])), /Invalid TURN setup/);
console.log('Cloudflare relay-only configuration and rejection tests passed offline');

const udp = 'turn:turn.cloudflare.com:3478?transport=udp';
const mixed = await issueLabRelay('test', 'dummy', mock([{ ...entry, urls: [udp, url] }]));
assert.deepEqual(mixed.iceServers[0].urls, ['turn:turn.securebit.chat:3478?transport=udp', url]);
