import { fetchDeviceTurn } from './deviceTurn.js';
// Keeps the credential for SecureBit's own TURN relay fresh.
//
// The relay's credential is no longer something the client carries: it is minted
// by the site (POST /api/turn-credentials, see deploy/turn-credentials.js) and
// expires according to the issuer TTL. This module fetches one at startup and again before it
// runs out, and writes it into the ICE list the connection managers already hold.
//
// The update is made IN PLACE on the existing entry objects. Every manager keeps a
// reference to window.SECUREBIT_ICE_SERVERS rather than a copy, so the next peer
// connection — and the next in-band ICE restart, which re-reads the list — picks
// up the new credential without anything else having to know it changed.
//
// The web build ships no relay entry at all: a TURN entry without a credential
// is refused by RTCPeerConnection, and a built-in credential is exactly what this
// replaced. So the first successful fetch ADDS the entry, and later ones renew it.
// Until then — or if the site cannot be reached — connections use STUN only.
// Only our relay's entries are touched; a TURN server the user configured
// themselves is never modified.

const ENDPOINT = '/api/turn-credentials';

// The hosted app never opts into legacy issuance, even if the external ICE
// config was blocked or cached before managed TURN was introduced.
const isHosted = target => ['https://securebit.chat', 'https://securebit-chat.fly.dev'].includes(target.location?.origin);
export function configureHostedTurn(target) {
    if (!isHosted(target)) return;
    if (target.SECUREBIT_MANAGED_TURN !== true || !Array.isArray(target.SECUREBIT_ICE_SERVERS) || !target.SECUREBIT_ICE_SERVERS.length) {
        target.SECUREBIT_ICE_SERVERS = [
            {urls:'stun:stun.cloudflare.com:3478'},
            {urls:'stun:stun.l.google.com:19302'},
            {urls:'stun:stun1.l.google.com:19302'},
        ];
    }
    target.SECUREBIT_MANAGED_TURN = true;
}
const OWN_RELAY_HOSTS = ['turn.securebit.chat', '144.172.96.126'];
const CF_URLS = new Set([
    'turn:turn.securebit.chat:3478?transport=udp',
    'turn:turn.securebit.chat:3478?transport=tcp',
    'turn:turn.securebit.chat:80?transport=tcp',
    'turns:turn.cloudflare.com:5349?transport=tcp',
    'turns:turn.cloudflare.com:443?transport=tcp',
]);
const managed = new WeakMap();
const MAX_FIELD = 512;
// How long to wait before trying again after a failed fetch.
const RETRY_DELAYS_MS = [60_000, 5 * 60_000, 15 * 60_000];

function relayHost(url) {
    const m = /^turns?:([^:?\s]+)/i.exec(String(url || '').trim());
    return m ? m[1].toLowerCase() : null;
}

/** True when an ICE entry points at SecureBit's own relay. */
export function isOwnRelayEntry(entry) {
    if (!entry || typeof entry !== 'object') return false;
    const urls = Array.isArray(entry.urls) ? entry.urls : [entry.urls];
    return urls.some((u) => OWN_RELAY_HOSTS.includes(relayHost(u)));
}

function isCleanField(value) {
    if (typeof value !== 'string' || value.length === 0 || value.length > MAX_FIELD) return false;
    for (let i = 0; i < value.length; i++) {
        const c = value.charCodeAt(i);
        if (c < 0x20 || c === 0x7f) return false;
    }
    return true;
}

/**
 * Write a fresh credential into every own-relay entry of `list`, in place. When
 * the list has no such entry yet and `cred.urls` names our relay, one is added.
 * @returns {boolean} whether anything was updated
 */
export function applyTurnCredentials(list, cred) {
    if (!Array.isArray(list) || !cred || !isCleanField(cred.username) || !isCleanField(cred.credential)) {
        return false;
    }
    if (cred.provider === 'cloudflare') {
        if (!Array.isArray(cred.urls) || !cred.urls.length || !cred.urls.every(url => CF_URLS.has(url))) return false;
        let entry = managed.get(list);
        if (!entry || !list.includes(entry)) {
            entry = {};
            managed.set(list, entry);
            list.push(entry);
        }
        Object.assign(entry, {urls: [...cred.urls], username:cred.username, credential:cred.credential});
        return true;
    }
    let updated = false;
    for (const entry of list) {
        if (!isOwnRelayEntry(entry)) continue;
        entry.username = cred.username;
        entry.credential = cred.credential;
        updated = true;
    }
    if (!updated && Array.isArray(cred.urls)) {
        // Only our relay's addresses may come from the response: the endpoint
        // is trusted to renew a password, not to point connections elsewhere.
        const urls = cred.urls.filter((u) => isCleanField(u) && OWN_RELAY_HOSTS.includes(relayHost(u)));
        if (urls.length > 0) {
            list.push({ urls, username: cred.username, credential: cred.credential });
            updated = true;
        }
    }
    return updated;
}

/** Pull the credential out of an endpoint response, or null if it is not usable. */
export function parseCredentialResponse(body, nowSeconds) {
    const server = body && Array.isArray(body.iceServers) ? body.iceServers[0] : null;
    if (!server || !isCleanField(server.username) || !isCleanField(server.credential)) return null;
    if (body.provider === 'cloudflare') {
        if (!Number.isSafeInteger(body.expires) || body.expires <= nowSeconds ||
            body.expires > nowSeconds + 330 || body.ttl !== 300 || !Array.isArray(server.urls) ||
            !server.urls.length || server.urls.length > CF_URLS.size || !server.urls.every(url => CF_URLS.has(url))) return null;
        return {provider:body.provider, urls:server.urls.slice(), username:server.username,
            credential:server.credential, expiry:body.expires, ttl:body.ttl};
    }
    if (body.provider != null) return null;
    // coturn REST-API usernames are "<expiry>:<label>"; refuse one already expired.
    const expiry = Number(String(server.username).split(':')[0]);
    if (!Number.isFinite(expiry) || expiry <= nowSeconds) return null;
    const ttl = Number(body.ttl);
    return {
        urls: Array.isArray(server.urls) ? server.urls.slice(0, 8) : [],
        username: server.username,
        credential: server.credential,
        expiry,
        ttl: Number.isFinite(ttl) && ttl > 0 ? ttl : expiry - nowSeconds,
    };
}

let started = false;

/**
 * Start keeping the relay credential fresh. Safe to call more than once.
 * @param {object} [opts]
 * @param {() => Array} [opts.getList]  the ICE list to update
 */
export function startTurnCredentialRefresh(opts = {}) {
    if (started || typeof window === 'undefined' || typeof fetch !== 'function') return;
    if (!opts.deviceAccess && isHosted(window)) return;
    started = true;

    const getList = opts.getList || (() => window.SECUREBIT_ICE_SERVERS);
    let expiry = 0;
    let ttl = 0;
    let timer = null;
    let failures = 0;

    const schedule = (ms) => {
        if (timer) clearTimeout(timer);
        timer = setTimeout(refresh, ms);
    };

    async function refresh() {
        timer = null;
        try {
            if (location.protocol !== 'https:') return;
            const res = opts.deviceAccess ? await fetchDeviceTurn() : await fetch(ENDPOINT, { method: 'POST', cache: 'no-store', credentials:'same-origin',
                mode:'same-origin', redirect:'error', signal:AbortSignal.timeout(12000) });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const cred = parseCredentialResponse(await res.json(), Date.now() / 1000);
            if (!cred) throw new Error('unusable response');
            if (!applyTurnCredentials(getList(), cred)) throw Error('Relay unavailable');
            expiry = cred.expiry;
            ttl = cred.ttl;
            failures = 0;
            // Renew at half-life, so a call started just before renewal still has
            // hours of validity left for the relay to refresh its allocation.
            schedule(Math.max(60, ttl / 2) * 1000);
            return true;
        } catch (_) {
            const delay = RETRY_DELAYS_MS[Math.min(failures, RETRY_DELAYS_MS.length - 1)];
            failures++;
            schedule(delay);
            return false;
        }
    }

    // Timers are throttled in background tabs and stop while a laptop sleeps; on
    // coming back, renew straight away if the credential is past its half-life.
    document.addEventListener('visibilitychange', () => {
        if (document.visibilityState !== 'visible') return;
        const now = Date.now() / 1000;
        if (!expiry || expiry - now < ttl / 2) refresh();
    });

    return refresh();
}

// The hosted web client exchanges a single invitation. Gather relay candidates
// alongside direct candidates so a NAT failure needs no second QR exchange.
const requests = new WeakMap();
export async function prepareHostedIce(list) {
    if (typeof window === 'undefined' || !window.SECUREBIT_MANAGED_TURN ||
        !Array.isArray(list) || list !== window.SECUREBIT_ICE_SERVERS) return;
    const now = Date.now();
    const previous = requests.get(list);
    if (previous?.pending) return previous.pending;
    if (previous?.retryAfter > now) return;
    const state = {retryAfter: now + 15000};
    requests.set(list, state);
    state.pending = (async () => {
        try {
            const response = await fetchDeviceTurn(6000);
            if (!response.ok) return;
            const cred = parseCredentialResponse(await response.json(), Date.now()/1000);
            if (cred?.provider !== 'cloudflare' || !applyTurnCredentials(list, cred)) return;
            state.retryAfter = cred.expiry * 1000 - 90000;
            state.expires = cred.expiry * 1000;
        } catch {
            // A missing relay never changes the configured ICE transport policy.
        } finally {
            state.pending = null;
            state.expires ??= previous?.expires;
            if (state.expires <= Date.now()) {
                const index = list.indexOf(managed.get(list));
                if (index >= 0) list.splice(index, 1);
                managed.delete(list);
            }
        }
    })();
    return state.pending;
}
