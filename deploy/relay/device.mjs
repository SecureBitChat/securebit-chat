// Self-enrollment proves possession of a per-tab key, not a person's identity.
// Private nginx upstream. IP and aggregate quotas still apply to brand new keys.
import { createHmac, randomBytes, timingSafeEqual, verify, createPublicKey } from 'node:crypto';
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';
import { issueRelay } from './cloudflare.mjs';

const origins = new Set(['https://securebit.chat','https://securebit-chat.fly.dev']);
const failure = status => ({status});
export function configured(env) {
    return env.SB_TURN_PREVIEW === '1' && !!env.SB_DEVICE_SECRET &&
        /^[a-zA-Z0-9_-]{1,128}$/.test(env.CF_TURN_ID || '') &&
        /^[!-~]{1,512}$/.test(env.CF_TURN_TOKEN || '');
}

export function deviceIssuer(env, request = fetch, clock = Date.now) {
    const mac = value => createHmac('sha256',env.SB_DEVICE_SECRET).update(value).digest('hex');
    const used = new Map(), quotas = new Map();
    let requests = 0;
    function consume(key, amount, duration, time) {
        let slot = quotas.get(key);
        if (!slot || slot.until <= time) {
            if (quotas.size >= 12000) return false;
            slot = {until:time+duration,count:0};
            quotas.set(key,slot);
        }
        return ++slot.count <= amount;
    }
    return async ({headers,method,url}, body) => {
        const now = clock();
        if (!configured(env)) return failure(503);
        const origin = headers.origin, ip = headers['x-device-ip'];
        if (method !== 'POST' || !origins.has(origin) || origin !== 'https://'+headers.host ||
            headers['x-forwarded-proto'] !== 'https' || !ip || !/^[0-9a-f.:]{3,48}$/i.test(ip) ||
            headers['content-type'] !== 'application/json') return failure(403);
        if (++requests % 64 === 0) {
            for (const [k,v] of used) if (v <= now) used.delete(k);
            for (const [k,v] of quotas) if (v.until <= now) quotas.delete(k);
        }
        const region = mac(ip);
        const key = body?.key;
        if (typeof key !== 'string' || !/^[A-Za-z0-9+/]{122}==$/.test(key)) return failure(400);
        // The ingress may change between requests behind a reverse proxy.
        // Rate limit each request at its observed IP, bind proof to origin and key.
        const binding = [origin,key].join('|');
        if (url === '/audio-lab/api/enroll') {
            if (!consume('enroll'+region,20,60000,now)) return failure(429);
            const nonce = (now+60000)+'.'+randomBytes(16).toString('hex');
            return {status:200,body:{challenge:nonce+'.'+mac(binding+'|'+nonce)}};
        }
        if (url !== '/audio-lab/api/turn-credentials') return failure(404);
        const {challenge,signature} = body;
        if (typeof challenge !== 'string' || !/^\d{13}\.\w{32}\.[a-f0-9]{64}$/.test(challenge) ||
            typeof signature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(signature)) return failure(403);
        const [expiry,nonce,tag] = challenge.split('.');
        if (+expiry <= now || +expiry > now+60000 || used.has(tag) ||
            !timingSafeEqual(Buffer.from(tag),Buffer.from(mac(binding+'|'+expiry+'.'+nonce)))) return failure(403);
        try {
            const pub = createPublicKey({key:Buffer.from(key,'base64'),format:'der',type:'spki'});
            if(pub.asymmetricKeyDetails?.namedCurve !== 'prime256v1' ||
                !verify('sha256',Buffer.from('SecureBit TURN v1|'+origin+'|'+challenge),
                    {key:pub,dsaEncoding:'ieee-p1363'},Buffer.from(signature,'base64'))) return failure(403);
        } catch {return failure(403);}
        if (!consume('device'+mac(key),1,60000,now) || !consume('ip'+region,8,60000,now) ||
            !consume('all',20,60000,now) || !consume('day',1000,86400000,now)) return failure(429);
        used.set(tag,+expiry);
        try {
            const {iceServers} = await issueRelay(env.CF_TURN_ID,env.CF_TURN_TOKEN,request);
            return {status:200,body:{provider:'cloudflare',ttl:300,expires:Math.floor(now/1000)+300,iceServers}};
        } catch {return failure(502);}
    };
}

// Fixed labels only. No headers, IPs, request bodies, credentials or session IDs.
export function createIssuerServer(env, request = fetch, log = console.info) {
    const issue = deviceIssuer(env, request);
    const counts = new Map();
    const flush = () => {
        if (!counts.size) return;
        log('turn-http ' + JSON.stringify(Object.fromEntries(counts)));
        counts.clear();
    };
    const timer = setInterval(flush, 60000);
    timer.unref();
    const server = createServer(async (req,res) => {
        res.setHeader('Cache-Control','private, no-store');
        res.setHeader('Content-Type','application/json');
        if (req.url === '/ready') {
            const ready = configured(env);
            return res.writeHead(ready ? 200 : 503).end(JSON.stringify({ready}));
        }
        const stage = req.url === '/audio-lab/api/enroll' ? 'enroll' :
            req.url === '/audio-lab/api/turn-credentials' ? 'issue' : 'unknown';
        res.once('finish', () => {
            const key = stage + '-' + res.statusCode;
            counts.set(key, (counts.get(key) || 0) + 1);
        });
        try {
            let text = '';
            for await(const c of req) {
                text += c;
                if (text.length > 1024) return res.writeHead(413).end();
            }
            const {status,body} = await issue(req,JSON.parse(text));
            res.writeHead(status).end(body ? JSON.stringify(body) : '');
        } catch {res.writeHead(400).end();}
    });
    server.once('close',()=>{clearInterval(timer);flush();});
    return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    createIssuerServer(process.env).listen(8789,'127.0.0.1');
}
