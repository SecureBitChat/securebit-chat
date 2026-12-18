// Optional loopback upstream for /api/turn-credentials. Never serve this module
// as a browser asset. The operator provisions per-device, expiring grant hashes.
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';
import { issueRelay } from './cloudflare.mjs';

export function makeIssuer(env, request = fetch, now = Date.now) {
    const origin = 'https://securebit.chat';
    const grants = new Set((env.TURN_GRANT_SHA256 || '').split(',').filter(x => /^[a-f0-9]{64}$/.test(x)));
    const until = Number(env.TURN_GRANTS_UNTIL);
    const enabled = env.TURN_PROVIDER === 'cloudflare' && env.CF_TURN_ID && env.CF_TURN_TOKEN &&
        Number.isSafeInteger(until) && grants.size > 0;
    const last = new Map();
    let minute = -1, issued = 0;
    return async ({ method, url, headers }) => {
        const time = now();
        if (!enabled || time + 300000 > until) return {status:503};
        if (url !== '/api/turn-credentials' || method !== 'POST' || headers.origin !== origin ||
            headers['x-forwarded-proto'] !== 'https') return {status:403};
        const token = headers['x-turn-grant'];
        if (!/^[a-f0-9]{64}$/.test(token || '')) return {status:403};
        const hash = createHash('sha256').update(token).digest('hex');
        if (!grants.has(hash)) return {status:403};
        if (minute !== Math.floor(time/60000)) {
            minute = Math.floor(time/60000);
            issued = 0;
        }
        if (issued >= 10 || time - (last.get(hash) ?? -Infinity) < 60000) return {status:429};
        ++issued;
        last.set(hash,time);
        try {
            const {iceServers} = await issueRelay(env.CF_TURN_ID, env.CF_TURN_TOKEN, request);
            return {status:200, body:{provider:'cloudflare', ttl:300, expires:Math.floor(time/1000)+300, iceServers}};
        } catch {
            return {status:502};
        }
    };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    const issue = makeIssuer(process.env);
    createServer(async (req,res) => {
        const {status,body} = await issue(req);
        res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'private, no-store'});
        res.end(body ? JSON.stringify(body) : '');
    }).listen(8789,'127.0.0.1');
}
