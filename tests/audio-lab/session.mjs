import { EnhancedSecureWebRTCManager as Manager } from '../../src/network/EnhancedSecureWebRTCManager.js';
import { EnhancedSecureCryptoUtils as Crypto } from '../../src/crypto/EnhancedSecureCryptoUtils.js';
import { TYPE, bindingTag, decodeText, serializeSdp } from '../../src/network/descriptor/sbq2.js';

import { PQ_KEM } from '../../src/crypto/pqKem.js';
const digest = async (b) => new Uint8Array(await crypto.subtle.digest('SHA-256', b));
const protocol = 'securebit/audio-lab/sframe-0005/v2';
export function check(ok) {
    if (!ok) throw Error('Audio lab refused session');
}

// Isolated adapter for the production SBQ2 handshake and Double Ratchet.
// No chat messages or file transfers share this laboratory's ratchet.
export class Session extends Manager {
    static async create(pc, channel, close) {
        window.EnhancedSecureCryptoUtils = Crypto;
        const p = Object.create(Session.prototype);
        Object.assign(p, {
            peerConnection: pc,
            dataChannel: channel,
            disconnect: close,
            _handshakeMode: 'sbq2',
            securityFeatures: {},
            ecdhKeyPair: await Crypto.generateECDHKeyPair(),
            ecdsaKeyPair: await Crypto.generateECDSAKeyPair(),
        });
        return p;
    }
    _secureLog() {}
    deliverMessageToUI() {}
    _notifyVerificationReadyIfPossible() {}
    initiateVerification() {}
    // Discard static chat keys. Only the independently derived ratchet is used.
    async _setEncryptionKeys() {}
    async describe(caller) {
        const tag = caller ? null : await bindingTag(digest, this._sbq2.remoteDescriptor);
        return (await this._sbq2BuildDescriptor(caller ? TYPE.OFFER : TYPE.ANSWER, { bindingTag: tag })).text;
    }
    async adopt(text, caller) {
        const d = this._sbq2AdoptRemoteDescriptor(decodeText(text), caller ? TYPE.ANSWER : TYPE.OFFER);
        if (caller) {
            const tag = await bindingTag(digest, this._sbq2.localDescriptor);
            check(tag.every((b, i) => b === d.bindingTag[i]));
        }
        await this.peerConnection.setRemoteDescription({
            type: caller ? 'answer' : 'offer',
            sdp: serializeSdp(d).sdp,
        });
    }
    async handshake(frame) {
        check(!this._sbq2.completed && ['key_blob', 'key_kem', 'key_proof'].includes(frame.type));
        // Mandatory regardless of the ordinary chat preference, even after restart.
        if (frame.type === 'key_blob') check(frame.pq?.v === PQ_KEM.VERSION && frame.pq.ek);
        if (frame.type === 'key_kem') check(frame.v === PQ_KEM.VERSION);
        await this._sbq2HandleHandshakeFrame(frame);
        if (frame.type === 'key_blob') check(this._sbq2.pq === true);
        if (this._sbq2.completed) this.requireHybrid();
    }
    requireHybrid() {
        const st = this._sbq2;
        check(
            !this.closed &&
                st?.completed &&
                st.proofVerified &&
                st.keysDerived &&
                st.pq === true &&
                this.securityFeatures.hasPostQuantumKeyExchange &&
                this.isRatchetActive(),
        );
    }
    confirm(input) {
        this.requireHybrid();
        check(this._validateSASCode(input));
        this.localConfirmed = true;
    }
    async mediaBase(seed, id, kid) {
        this.requireHybrid();
        check(this.localConfirmed && this.remoteConfirmed && seed.length === 32);
        const key = await crypto.subtle.importKey('raw', seed, 'HKDF', false, ['deriveBits']);
        seed.fill(0);
        const info = new TextEncoder().encode(JSON.stringify([protocol, id, kid]));
        const bits = await crypto.subtle.deriveBits(
            {
                name: 'HKDF',
                hash: 'SHA-256',
                salt: Uint8Array.from(this.sessionSalt),
                info,
            },
            key,
            256,
        );
        this.requireHybrid();
        return new Uint8Array(bits);
    }
    async send(type, data = {}) {
        this.requireHybrid();
        check(this.localConfirmed && (type === 'confirm' || this.remoteConfirmed));
        const packet = await this._ratchet.encrypt(JSON.stringify({ protocol, type, data }));
        this.requireHybrid();
        this.dataChannel.send(JSON.stringify(packet));
    }
    async receive(packet) {
        this.requireHybrid();
        const msg = JSON.parse(await this._ratchet.decrypt(packet.header, packet.ciphertext));
        this.requireHybrid();
        check(msg.protocol === protocol);
        if (msg.type === 'confirm') {
            check(!this.remoteConfirmed);
            this.remoteConfirmed = true;
        } else check(this.localConfirmed && this.remoteConfirmed);
        return msg;
    }
    dispose() {
        this.closed = true;
        const st = this._sbq2;
        clearTimeout(st?.timer);
        for (const secret of [st?.kemPair?.decapsulationKey, st?.localSecret, st?.remoteSecret])
            secret?.fill(0);
        this._ratchet?.destroy();
        this.ecdhKeyPair = this.ecdsaKeyPair = this.verificationCode = null;
    }
}
