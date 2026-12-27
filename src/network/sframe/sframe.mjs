// RFC 9605, suite 0x0005. One fresh base key per sender, track and call leg.
// This profile sends complete Opus or VP8 frames, no external metadata.
const enc = new TextEncoder();
const join = (...parts) => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let pos = 0;
    for (const p of parts) {
        out.set(p, pos);
        pos += p.length;
    }
    return out;
};
function field(n) {
    if (!Number.isSafeInteger(n) || n < 0) throw Error('counter exhausted');
    if (n < 8) return [n, new Uint8Array()];
    const bytes = [];
    do {
        bytes.unshift(n % 256);
        n = Math.floor(n / 256);
    } while (n);
    return [7 + bytes.length, new Uint8Array(bytes)];
}
function header(kid, ctr) {
    const [k, id] = field(kid),
        [c, count] = field(ctr);
    return join(Uint8Array.of(k * 16 + c), id, count);
}
export async function context(base, kid, usage) {
    const input = await crypto.subtle.importKey('raw', base, 'HKDF', false, ['deriveBits']);
    const suffix = new Uint8Array(10);
    new DataView(suffix.buffer).setBigUint64(0, BigInt(kid));
    suffix[9] = 5;
    const expand = (label, length) =>
        crypto.subtle.deriveBits(
            {
                name: 'HKDF',
                hash: 'SHA-512',
                salt: new Uint8Array(),
                info: join(enc.encode('SFrame 1.0 Secret ' + label + ' '), suffix),
            },
            input,
            length,
        );
    const bits = new Uint8Array(await expand('key', 256));
    const key = await crypto.subtle.importKey('raw', bits, 'AES-GCM', false, [usage]);
    bits.fill(0);
    const salt = new Uint8Array(await expand('salt', 96));
    function params(ctr, h, metadata) {
        const iv = salt.slice();
        for (let i = 11; ctr; i--, ctr = Math.floor(ctr / 256)) iv[i] ^= ctr % 256;
        return { name: 'AES-GCM', iv, additionalData: join(h, metadata), tagLength: 128 };
    }
    let counter = 0,
        highest = -1;
    const seen = new Set();
    // Worker TransformStream serializes operations for each direction.
    if (usage === 'encrypt')
        return async (data, metadata = new Uint8Array()) => {
            // Bound a single stream well below 2^32 invocations.
            if (counter >= 2 ** 24) throw Error('end call');
            const ctr = counter++,
                h = header(kid, ctr);
            const cipher = await crypto.subtle.encrypt(params(ctr, h, metadata), key, data);
            return join(h, new Uint8Array(cipher)).buffer;
        };
    return async (data, metadata = new Uint8Array()) => {
        const packet = new Uint8Array(data);
        let offset = 1;
        function read(n) {
            if (n < 8) return n;
            let v = 0;
            for (let i = 0; i < n - 7; i++) v = v * 256 + packet[offset++];
            return v;
        }
        const id = read(packet[0] >> 4),
            ctr = read(packet[0] & 15);
        if (
            id !== kid ||
            !Number.isSafeInteger(ctr) ||
            ctr >= 2 ** 24 ||
            ctr <= highest - 128 ||
            seen.has(ctr) ||
            offset + 16 > packet.length
        )
            return null;
        const h = header(id, ctr);
        if (offset !== h.length || !h.every((b, i) => packet[i] === b)) return null;
        let clear;
        try {
            clear = await crypto.subtle.decrypt(params(ctr, h, metadata), key, packet.subarray(offset));
        } catch (e) {
            if (e.name === 'OperationError') return null;
            throw e;
        }
        highest = Math.max(highest, ctr);
        seen.add(ctr);
        for (const n of seen) if (n <= highest - 128) seen.delete(n);
        return clear;
    };
}
