// Local SB3 authentication. One attempt per connection.
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { generateKemKeyPair, encapsulate, decapsulate, hybridIkm } from '../crypto/pqKem.js';
import { EnhancedSecureCryptoUtils as Crypto } from '../crypto/EnhancedSecureCryptoUtils.js';
import { DoubleRatchet } from '../crypto/DoubleRatchet.js';
import { encodeDescriptor, decodeDescriptor, parseSdp, serializeSdp, pruneCandidates,
    toBase64Url, fromBase64Url } from '../network/descriptor/sbq2.js';

const subtle = globalThis.crypto.subtle;
const ascii = s => new TextEncoder().encode(s);
const prefix = 'SB3:01:';
const context = ascii('SecureBit/SB3/01');
const ec = name => ({ name, namedCurve: 'P-384' });
const signEC = { name: 'ECDSA', hash: 'SHA-384' };
const raw = async key => new Uint8Array(await subtle.exportKey('raw', key));
const digest = async (...parts) => new Uint8Array(await subtle.digest('SHA-384', join(...parts)));
const header = (type, role) => Uint8Array.of(3, 1, type, role);
const equal = (a,b) => a.length === b.length && a.every((x,i) => x === b[i]);
const requireValid = ok => { if (!ok) throw Error('SB3 authentication rejected'); };

function join(...parts) {
    const out = new Uint8Array(parts.reduce((n,p) => n+p.length, 0));
    let cursor = 0;
    for (const p of parts) { out.set(p, cursor); cursor += p.length; }
    return out;
}

function field(bytes) {
    requireValid(bytes.length < 65536);
    return join(Uint8Array.of(bytes.length >>> 8, bytes.length & 255), bytes);
}

function frame(input, type, role, size) {
    requireValid(input instanceof Uint8Array && input.length === size);
    const copy = new Uint8Array(input);
    requireValid(equal(copy.subarray(0,4), header(type,role)));
    return copy;
}

export function readDescriptor(text, role, now = Date.now()) {
    requireValid(typeof text === 'string' && text.length <= 1024);
    const canonical = text.replace(/[ \r\n\t]/g,'');
    requireValid(canonical.startsWith(prefix));
    const bytes = fromBase64Url(canonical.slice(prefix.length));
    requireValid(canonical === prefix + toBase64Url(bytes));
    const d = decodeDescriptor(bytes, { nowMs: now });
    // Both local and remote descriptors must carry ICE routes before sharing.
    requireValid(d.candidates.length > 0 && d.type === role && d.commitment?.length === 16 &&
        d.expiresAtMs > now && d.expiresAtMs <= now + 660000);
    requireValid(equal(bytes, encodeDescriptor({ ...d, sdpFields: d })));
    return { bytes, d };
}

// A consumed offer cannot trigger another answer in this module instance.
// Keep only its random commitment and expiry, never SDP or a contact ID.
const consumed = new Map();
function consumeOffer(d) {
    const now = Date.now();
    for (const [key, expires] of consumed) if (expires <= now) consumed.delete(key);
    const id = toBase64Url(d.commitment);
    requireValid(!consumed.has(id) && consumed.size < 256);
    consumed.set(id, d.expiresAtMs);
}

const commitment = async hello => (await digest(context, ascii('/hello'), hello)).slice(0,16);
const binding = async offer => (await digest(context, ascii('/offer'), offer)).slice(0,8);

export function transcript(descriptors, hellos, ciphertexts) {
    const fields = [...descriptors, ...hellos, ...ciphertexts];
    return join(context, ascii('/transcript'), ...fields.map(field));
}

const proofInput = (role, hash) => join(context, ascii('/proof'), Uint8Array.of(role), hash);
export async function verifyProof(role, hello, hash, input) {
    const proof = frame(input, 3, role, 4727);
    const identity = frame(hello, 1, role, 4390);
    const pub = await subtle.importKey('raw', identity.slice(133,230), ec('ECDSA'), false, ['verify']);
    const msg = proofInput(role, hash);
    requireValid(await subtle.verify(signEC, pub, proof.slice(4,100), msg));
    requireValid(ml_dsa87.verify(proof.slice(100), msg, identity.slice(230,2822), { context }));
}

export async function authMaterial(ikm, hash) {
    const key = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits','deriveKey']);
    const params = label => ({ name: 'HKDF', hash: 'SHA-384', salt: hash, info: join(context, ascii(label)) });
    const bits = new Uint8Array(await subtle.deriveBits(params('/sas'), key, 48));
    const sas = String(bits.reduce((n,b) => n*256+b,0) % 10000000).padStart(7,'0');
    bits.fill(0);
    const confirmation = await subtle.deriveKey(params('/confirm'), key,
        { name: 'HMAC', hash: 'SHA-384', length: 384 }, false, ['sign','verify']);
    return { sas, confirmation };
}

// Callers own the WebRTC connection. Feed only its ordered, reliable binary channel.
// Every operation claims its stage before awaiting. A second or late call kills the attempt.
export async function createPeer(role) {
    requireValid(role === 0 || role === 1);
    const peer = 1-role;
    const descriptors = [], hellos = [], ciphertexts = [], parsed = [];
    let dh = await subtle.generateKey(ec('ECDH'), false, ['deriveBits']);
    let signing = await subtle.generateKey(ec('ECDSA'), false, ['sign','verify']);
    const kem = generateKemKeyPair();
    const dsa = ml_dsa87.keygen();
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    hellos[role] = join(header(1,role), nonce, await raw(dh.publicKey), await raw(signing.publicKey),
        dsa.publicKey, kem.encapsulationKey);
    let phase = role ? 'read' : 'write';
    let remoteDH, sent, received, hash, auth, ratchet, deadline = Date.now()+600000;
    const wipe = () => {
        kem.decapsulationKey.fill(0);
        dsa.secretKey.fill(0);
        sent?.fill(0);
        received?.fill(0);
        auth = null;
    };
    const life = new AbortController();
    let timer, transport;
    let operations = Promise.resolve();
    const requireLive = () => {
        if (transport && transport.connectionState !== 'connected') {
            close();
            throw Error('SB3 transport closed');
        }
    };
    function queue(method, ...args) {
        const task = operations.then(async () => {
            requireLive();
            requireValid(phase === 'ready');
            try {
                const value = await ratchet[method](...args);
                requireLive();
                requireValid(phase === 'ready');
                return value;
            } finally {
                if (phase === 'closed') ratchet.destroy();
            }
        });
        operations = task.catch(() => {});
        return task;
    }
    function onState() {
        if (transport?.connectionState !== 'connected') close();
    }
    function armExpiry() {
        clearTimeout(timer);
        timer = setTimeout(close, Math.max(0,deadline-Date.now()));
        timer.unref?.();
    }
    armExpiry();
    function close() {
        clearTimeout(timer);
        transport?.removeEventListener?.('connectionstatechange',onState);
        transport = null;
        signing = dh = remoteDH = null;
        phase = 'closed';
        wipe();
        if (!life.signal.aborted) life.abort();
        ratchet?.destroy();
    }
    const step = (expected, next, fn) => async (...args) => {
        try {
            requireLive();
            requireValid(phase === expected && Date.now() < deadline);
            phase = 'busy';
            const result = await fn(...args);
            requireLive();
            requireValid(phase === 'busy' && Date.now() < deadline);
            if (next === 'ready') {
                clearTimeout(timer);
                dh = remoteDH = null;
            }
            phase = next;
            return result;
        } catch (e) { close(); throw e; }
    };
    const record = (who, text) => {
        const {d,bytes} = readDescriptor(text,who);
        descriptors[who] = bytes;
        parsed[who] = d;
        deadline = Math.min(deadline, d.expiresAtMs);
        armExpiry();
        return d;
    };
    const confirmInput = who => join(header(4,who),hash);
    return Object.freeze({
        close,
        signal: life.signal,
        write: step('write', role ? 'open' : 'read', async sdp => {
            const fields = parseSdp(sdp);
            const bytes = encodeDescriptor({
                type: role, expiresAtMs: deadline,
                sdpFields: { ...fields, candidates: pruneCandidates(fields.candidates) },
                commitment: await commitment(hellos[role]),
                bindingTag: role ? await binding(descriptors[0]) : null,
            });
            const text = prefix + toBase64Url(bytes);
            record(role,text);
            return text;
        }),
        read: step('read', role ? 'write' : 'open', async text => {
            const d = record(peer,text);
            if (role) consumeOffer(d);
            else requireValid(equal(d.bindingTag, await binding(descriptors[0])));
            return serializeSdp(d);
        }),
        hello: step('open','hello', async pc => {
            requireValid(pc.connectionState === 'connected');
            transport = pc;
            pc.addEventListener?.('connectionstatechange',onState);
            for (const [who, desc] of [[role,pc.localDescription],[peer,pc.remoteDescription]]) {
                requireValid(desc.type === (who ? 'answer' : 'offer'));
                requireValid(equal(parseSdp(desc.sdp).fingerprint,parsed[who].fingerprint));
            }
            requireValid(!equal(parsed[0].fingerprint, parsed[1].fingerprint));
            return hellos[role].slice();
        }),
        receiveHello: step('hello','kem', async input => {
            const h = frame(input,1,peer,4390);
            requireValid(equal(await commitment(h),parsed[peer].commitment));
            requireValid(!equal(h.slice(4,36),nonce));
            requireValid(!equal(h.slice(36,133), h.slice(133,230)));
            hellos[peer] = h;
            remoteDH = await subtle.importKey('raw', h.slice(36,133), ec('ECDH'), false, []);
            const outgoing = encapsulate(h.slice(2822));
            sent = outgoing.sharedSecret;
            ciphertexts[role] = join(header(2,role), outgoing.ciphertext);
            return ciphertexts[role].slice();
        }),
        receiveKem: step('kem','proof', async input => {
            ciphertexts[peer] = frame(input,2,peer,1572);
            received = decapsulate(ciphertexts[peer].slice(4),kem.decapsulationKey);
            hash = await digest(transcript(descriptors,hellos,ciphertexts));
            const msg = proofInput(role,hash);
            const signature = new Uint8Array(await subtle.sign(signEC,signing.privateKey,msg));
            signing = null;
            const pq = ml_dsa87.sign(msg,dsa.secretKey,{context});
            dsa.secretKey.fill(0);
            return join(header(3,role), signature, pq);
        }),
        receiveProof: step('proof','compare', async input => {
            await verifyProof(peer,hellos[peer],hash,input);
            const bits = new Uint8Array(await subtle.deriveBits({ name:'ECDH', public:remoteDH },dh.privateKey,256));
            const ikm = hybridIkm(bits,role ? received : sent,role ? sent : received);
            bits.fill(0);
            try { auth = await authMaterial(ikm,hash); } finally { ikm.fill(0); }
            return auth.sas;
        }),
        // Only the local human comparison may supply this argument. Never echo it to the peer.
        confirm: step('compare','confirmed', async code => {
            requireValid(code === auth.sas);
            const tag = await subtle.sign('HMAC',auth.confirmation,confirmInput(role));
            return join(header(4,role),new Uint8Array(tag));
        }),
        finish: step('confirmed','ready', async input => {
            const f = frame(input,4,peer,52);
            requireValid(await subtle.verify('HMAC',auth.confirmation,f.slice(4),confirmInput(peer)));
            const salt = new Uint8Array(await subtle.digest('SHA-512',join(context,ascii('/keys'),hash)));
            const keys = await Crypto.deriveSharedKeys(dh.privateKey,remoteDH,salt,
                {pqSecrets:role ? {offer:received,answer:sent} : {offer:sent,answer:received}});
            wipe();
            try {
                requireValid(phase === 'busy');
                ratchet = new DoubleRatchet();
                await ratchet.init({sharedSecret:keys.ratchetRoot,sessionSalt:salt,
                    selfPrivateKey:dh.privateKey,remotePublicKey:remoteDH,isInitiator:role===0});
            } finally { keys.ratchetRoot.fill(0); }
            requireValid(keys.postQuantum === true);
            return Object.freeze({
                // The report runs in a separate bundle. Expose only a live binding
                // predicate after both signatures and mutual confirmation passed.
                isBoundTo: pc => phase === 'ready' && !!pc && pc === transport && pc.connectionState === 'connected',
                get canEncrypt(){return phase==='ready' && ratchet.canEncrypt},
                get isInitialised(){return phase==='ready' && ratchet.isInitialised},
                destroy: close,
                keys: Object.freeze({messageKey:keys.messageKey,macKey:keys.macKey,metadataKey:keys.metadataKey}),
                salt: salt.slice(),
                fingerprint: toBase64Url(hash),
                encrypt: text => queue('encrypt',text),
                decrypt: (header,ciphertext) => queue('decrypt',header,ciphertext)
            });
        }),
    });
}
