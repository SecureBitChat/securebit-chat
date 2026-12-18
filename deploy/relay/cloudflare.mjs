// Node-only helper for the hosted web client and audio preview. Never bundle the API token.
const allowed = new Set([
    'turn:turn.cloudflare.com:3478?transport=udp',
    'turn:turn.cloudflare.com:3478?transport=tcp',
    'turn:turn.cloudflare.com:80?transport=tcp',
    'turns:turn.cloudflare.com:5349?transport=tcp',
    'turns:turn.cloudflare.com:443?transport=tcp',
]);

const valid = (s) => typeof s === 'string' && /^[!-~]{1,512}$/.test(s);

export async function issueRelay(keyId, token, request = fetch) {
    if (typeof window !== 'undefined' || typeof keyId !== 'string' ||
        !/^[a-zA-Z0-9_-]{1,128}$/.test(keyId) || !valid(token)) {
        throw Error('Invalid TURN setup');
    }
    const response = await request(
        `https://rtc.live.cloudflare.com/v1/turn/keys/${keyId}/credentials/generate-ice-servers`,
        {
            method: 'POST',
            redirect: 'error',
            headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
            body: JSON.stringify({ ttl: 300 }),
            signal: AbortSignal.timeout(10000),
        },
    );
    if (!response.ok) throw Error('Relay unavailable');
    const { iceServers } = await response.json();
    if (Array.isArray(iceServers)) {
        for (const entry of iceServers) {
            if (!Array.isArray(entry?.urls) || !valid(entry.username) || !valid(entry.credential)) continue;
            // Custom hostname only for UDP/TCP. TLS needs the provider certificate.
            const urls = entry.urls.filter(url => allowed.has(url)).map(url =>
                url.replace(/^turn:turn\.cloudflare\.com:/, 'turn:turn.securebit.chat:'),
            );
            if (urls.length) return {
                iceTransportPolicy: 'relay',
                iceServers: [{ urls, username: entry.username, credential: entry.credential }],
            };
        }
    }
    throw Error('No Cloudflare relay');
}
