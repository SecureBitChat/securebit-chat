import { applyTurnCredentials, parseCredentialResponse } from '../../src/network/turnCredentials.js';

export async function labIce(mode, request = fetch) {
    if (mode === 'stun') {
        return {
            iceServers: [{ urls: ['stun:stun.cloudflare.com:3478', 'stun:stun.l.google.com:19302'] }],
            iceTransportPolicy: 'all',
        };
    }
    if (mode !== 'relay') throw Error('Unknown ICE policy');
    const response = await request('/api/turn-credentials', {
        method: 'POST',
        mode: 'same-origin',
        credentials: 'omit',
        redirect: 'error',
        cache: 'no-store',
        signal: AbortSignal.timeout(10000),
    });
    if (!response.ok) throw Error('TURN unavailable');
    const credential = parseCredentialResponse(await response.json(), Date.now() / 1000);
    const iceServers = [];
    if (!applyTurnCredentials(iceServers, credential)) throw Error('Invalid relay configuration');
    return { iceServers, iceTransportPolicy: 'relay' };
}
