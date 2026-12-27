import { gatherMedia } from './mediaIce.mjs';
import { prepareHostedIce } from '../turnCredentials.js';
// One isolated media PC per call. Only authenticated ratchet messages reach receive().
export const audioPrefix = '{"type":"fake","sbAudioV1":';
const check = ok => { if (!ok) throw Error('Protected audio unavailable'); };
export function verifiedAudio(m) {
    const st = m._sb3 || m._sbq2;
    const authenticated = m._handshakeMode === 'sb3'
        ? !!m._sb3 && m._ratchet === m._sb3
        : m._isSbq2() && st?.completed && st.keysDerived && st.proofVerified && st.pq === true;
    return !!(m.isVerified && m.localVerificationConfirmed && m.remoteVerificationConfirmed &&
        m.bothVerificationsConfirmed && !m._callGroupContext && !m._externalMediaStream &&
        m._mutualAudioSas === st && authenticated && m.securityFeatures?.hasPostQuantumKeyExchange &&
        m.isRatchetActive() && m._ratchet.canEncrypt && m.sessionSalt?.length >= 16 &&
        m.dataChannel?.readyState === 'open');
}

const supported = () =>
    isSecureContext &&
    typeof RTCRtpScriptTransform === 'function' &&
    typeof Worker === 'function' &&
    typeof TransformStream === 'function' &&
    crypto.subtle &&
    'transform' in RTCRtpSender.prototype &&
    'transform' in RTCRtpReceiver.prototype;

export function createAudioCall(m, id, caller) {
    check(supported() && verifiedAudio(m) && !document.hidden);
    const pc = m.peerConnection, channel = m.dataChannel, ratchet = m._ratchet;
    const handshake = m._sb3 || m._sbq2, salt = Uint8Array.from(m.sessionSalt);
    const ice = { ...m._buildPeerConnectionConfig(), iceCandidatePoolSize: 0 };
    const chatPolicy = pc.getConfiguration().iceTransportPolicy;
    // A settings change cannot retroactively make a direct chat private.
    if (m._isRelayOnlyMode()) check(chatPolicy === 'relay');
    if (chatPolicy === 'relay') {
        ice.iceTransportPolicy = 'relay';
        check(m._hasTurnServer());
    }
    const events = new AbortController();
    let media, worker, track, timer, localKey, remoteKey, retry, watchdog;
    let closed = false, phase = caller ? 'inviting' : 'invited', queue = Promise.resolve();
    function guard() {
        check(!closed && m._protectedAudio === api && verifiedAudio(m) &&
            (m._sb3 || m._sbq2) === handshake && m._ratchet === ratchet && pc === m.peerConnection &&
            channel === m.dataChannel && (!m._isRelayOnlyMode() || ice.iceTransportPolicy === 'relay'));
    }
    async function send(type, data = {}) {
        await m._sendAudioControl(ratchet, {type, data: {...data, id}}, guard);
    }
    async function mediaBase(seed, id, kid) {
        guard();
        const key = await crypto.subtle.importKey('raw', seed, 'HKDF', false, ['deriveBits']);
        seed.fill(0);
        const info = new TextEncoder().encode(JSON.stringify([audioPrefix, id, kid]));
        return new Uint8Array(await crypto.subtle.deriveBits(
            { name: 'HKDF', hash: 'SHA-256', salt, info }, key, 256));
    }
    let closing, acknowledge;
    function end(notify = true, error = null, remote = false) {
        if (closed) return closing;
        closed = true;
        events.abort();
        clearTimeout(timer);
        clearInterval(retry);
        clearInterval(watchdog);
        // Stop capture and playback immediately. Never detach a transform
        // from a live sender, even while waiting for the encrypted hangup.
        track?.stop();
        for (const t of m.remoteMediaStream?.getTracks() || []) t.enabled = false;
        worker?.terminate();
        localKey?.fill(0);
        remoteKey?.fill(0);
        function release() {
            media?.close();
            if (m._protectedAudio !== api) return;
            m._protectedAudio = null;
            m.localMediaStream = m.remoteMediaStream = null;
            m._updateCallState({active:false, phase:'idle', callId:null, sframe:false,
                micEnabled:false, withVideo:false, remoteHasVideo:false, error});
        }
        if ((!notify && !remote) || m._ratchet !== ratchet || !verifiedAudio(m)) return release();
        const signal = type => m._sendAudioControl(ratchet, {type, data:{id}});
        if (error) {
            release();
            return signal('end').catch(() => {});
        }
        // The preview disconnects the chat as soon as endCall resolves. Keep
        // the authenticated channel alive until the peer has handled this ID.
        // Older clients can close without acknowledging, so bound the wait.
        closing = new Promise(resolve => {
            const timeout = setTimeout(resolve, 2000);
            acknowledge = () => { clearTimeout(timeout); resolve(); };
            channel.addEventListener('close', acknowledge, {once:true});
            if (remote) signal('end-ack').then(acknowledge, acknowledge);
            else signal('end').catch(acknowledge);
        }).finally(() => {
            channel.removeEventListener('close', acknowledge);
            acknowledge = null;
            release();
        });
        return closing;
    }
    const fail = () => end(true, 'sframe_unavailable');
    function enqueue(fn) {
        queue = queue.then(() => { guard(); return fn(); }).catch(fail);
        return queue;
    }
    function deadline(ms = 90000) {
        clearTimeout(timer);
        timer = setTimeout(fail, ms);
    }
    // A temporary loss never replaces the session, worker, transceiver or SFrame counters.
    // Only the authenticated metadata changes. Each side owns one challenge.
    let established = false,
        muted = false,
        expires = 0,
        localHold = false,
        remoteHold = false;
    let localChallenge = '',
        remoteChallenge = '',
        epoch = '',
        endpoints,
        restartPending = false;
    const healthy = (link) =>
        link?.connectionState === 'connected' && ['connected', 'completed'].includes(link.iceConnectionState);
    function intact() {
        guard();
        const { t, send, receive } = endpoints;
        check(
            channel.readyState === 'open' &&
            media.getTransceivers().length === 1 &&
            media.getTransceivers()[0] === t &&
            t.sender.transform === send &&
            t.receiver.transform === receive &&
            t.sender.track === track &&
            track.readyState === 'live' &&
            t.receiver.track.readyState === 'live',
        );
        check(!expires || Date.now() < expires);
    }
    function pauseVoice() {
        if (!established || closed) return end();
        track.enabled = false;
        if (m.remoteMediaStream) for (const t of m.remoteMediaStream.getTracks()) t.enabled = false;
        m.remoteMediaStream = null;
        m._updateCallState({phase:'connecting'});
        authenticatedReceiver = null;
        peerAuthenticated = false;
        epoch = null;
        worker.postMessage(null);
        if (!expires) {
            expires = Date.now() + 30000;
            deadline(30000);
            // iOS can coalesce visibility and ICE events while the page is frozen.
            retry = setInterval(() => {
                if (expires) enqueue(recover);
            }, 750);
        }
    }
    function hold() {
        if (closed || localHold) return;
        pauseVoice();
        if (closed) return;
        localHold = true;
        enqueue(() => send('hold', { id }));
    }
    function probe() {
        if (localHold || remoteHold || closed || !expires || epoch !== null) return;
        intact();
        if (!healthy(pc) || !healthy(media) || document.hidden || track.muted || restartPending) return;
        epoch = JSON.stringify(caller ? [localChallenge, remoteChallenge] : [remoteChallenge, localChallenge]);
        worker.postMessage(epoch);
    }
    async function recover() {
        if (closed || !expires) return;
        intact();
        if (document.hidden || track.muted || !healthy(pc) || !healthy(media) || restartPending) return;
        if (localHold) {
            localHold = false;
            localChallenge = crypto.randomUUID();
            await send('resume', { id, challenge: localChallenge });
        }
        probe();
    }
    async function refreshRelay() {
        await prepareHostedIce(ice.iceServers);
        intact();
        // Preserve the original transport policy and refresh only server credentials.
        const config = media.getConfiguration();
        if (ice.iceTransportPolicy === 'relay') check(config.iceTransportPolicy === 'relay');
        media.setConfiguration({...config, iceServers: m._buildPeerConnectionConfig().iceServers});
    }
    async function restartMedia() {
        if (restartPending || !healthy(pc)) return;
        intact();
        restartPending = true;
        if (!caller) return send('restart-request', { id });
        await refreshRelay();
        media.restartIce();
        const sdp = await gather(media);
        intact();
        await send('restart-offer', { id, sdp });
    }
    async function recoverySignal(type, data) {
        if (type === 'hold') {
            remoteHold = true;
            return pauseVoice();
        }
        if (type === 'resume') {
            check(
                remoteHold &&
                    typeof data.challenge === 'string' &&
                    data.challenge.length === 36 &&
                    data.challenge !== remoteChallenge,
            );
            remoteChallenge = data.challenge;
            remoteHold = false;
            return recover();
        }
        if (type === 'restart-request') {
            check(caller);
            return restartMedia();
        }
        const kind = caller ? 'answer' : 'offer';
        check(type === 'restart-' + kind && data.sdp?.type === kind && (caller ? restartPending : remoteHold));
        intact();
        // ICE credentials may change. The existing DTLS identity may not.
        const fingerprints = (sdp) => sdp.match(/^a=fingerprint:.*$/gm)?.join('|');
        const previous = fingerprints(media.remoteDescription.sdp);
        check(previous && previous === fingerprints(data.sdp.sdp));
        restartPending = true;
        check(data.sdp.sdp.match(/^m=/gm)?.length === 1 && /^m=audio /m.test(data.sdp.sdp));
        if (!caller) await refreshRelay();
        await media.setRemoteDescription(data.sdp);
        if (!caller) await send('restart-answer', { id, sdp: await gather(media) });
        intact();
        restartPending = false;
        await recover();
    }
    function checkConnection(link) {
        if (closed) return;
        const states = [link.connectionState, link.iceConnectionState];
        if (states.includes('closed')) return end();
        if (states.includes('failed') || states.includes('disconnected')) {
            if (!established || (link === pc && states.includes('failed'))) return end();
            hold();
        }
        if (!expires) return;
        enqueue(async () => {
            if (!expires) return;
            if (media.iceConnectionState === 'failed' || media.connectionState === 'failed') await restartMedia();
            await recover();
        });
    }
    function connection() {
        guard();
        const link = new RTCPeerConnection(ice);
        if (ice.iceTransportPolicy === 'relay' && link.getConfiguration().iceTransportPolicy !== 'relay') {
            link.close();
            throw Error('Relay required');
        }
        link.onconnectionstatechange = link.oniceconnectionstatechange = () => checkConnection(link);
        return link;
    }
    function gather(link) {
        return gatherMedia(link, ice.iceTransportPolicy === 'relay', guard);
    }
    let authenticatedReceiver,
        peerAuthenticated = false;
    function enableVoice() {
        if (!authenticatedReceiver || !peerAuthenticated) return;
        guard();
        check(phase === 'active' && track.readyState === 'live');
        intact();
        check(established || (!document.hidden && !track.muted));
        if (
            expires &&
            (!healthy(pc) ||
                !healthy(media) ||
                document.hidden ||
                localHold ||
                remoteHold ||
                restartPending ||
                track.muted)
        )
            return hold();
        clearInterval(retry);
        expires = 0;
        established = true;
        authenticatedReceiver.track.enabled = true;
        m.remoteMediaStream = new MediaStream([authenticatedReceiver.track]);
        deadline();
        track.enabled = !muted;
        m._updateCallState({phase:'active'});
    }
    async function prepare(offer) {
        await prepareHostedIce(ice.iceServers);
        guard();
        check(!document.hidden);
        if (caller) localKey = crypto.getRandomValues(new Uint8Array(32));
        const seed = caller ? Array.from(localKey) : null;
        media = connection();
        let receiver;
        media.ontrack = (e) => {
            if (e.track.kind !== 'audio' || receiver) return end();
            receiver = e.receiver;
        };
        if (offer) await media.setRemoteDescription(offer);
        guard();
        const t = caller ? media.addTransceiver('audio', { direction: 'sendrecv' }) : media.getTransceivers()[0];
        check(media.getTransceivers().length === 1 && t.receiver.track.kind === 'audio');
        t.direction = 'sendrecv';
        worker = new Worker('/dist/sframe-worker.js', { type: 'module' });
        worker.onerror = worker.onmessageerror = fail;
        const pending = new Set(['encrypt', 'decrypt']);
        const attached = new Promise((resolve) => {
            events.signal.addEventListener("abort", () => resolve(), {once:true});
            worker.onmessage = ({ data }) => {
                if (closed || data === 'closed') return fail();
                if (data?.epoch !== undefined && data.epoch !== epoch) return;
                if (data?.type === 'alive' && peerAuthenticated && authenticatedReceiver && !expires)
                    return deadline();
                if (data?.type === 'authenticated')
                    return enqueue(async () => {
                        if (data.epoch !== epoch || epoch === null) return;
                        check(
                            phase === 'active' && receiver === t.receiver && media.getTransceivers().length === 1,
                        );
                        authenticatedReceiver = receiver;
                        await send('authenticated', { id, epoch });
                        enableVoice();
                    });
                if (pending.delete(data) && !pending.size) resolve();
            };
        });
        async function attach(endpoint, usage, seed, kid) {
            const base = await mediaBase(seed, id, kid);
            guard();
            endpoint.transform = new RTCRtpScriptTransform(worker, { usage, base, kid });
            base.fill(0);
        }
        await attach(t.sender, 'encrypt', localKey, caller ? 1 : 2);
        await attach(t.receiver, 'decrypt', remoteKey, caller ? 2 : 1);
        await attached;
        guard();
        check(t.sender.transform && t.receiver.transform);
        endpoints = { t, send: t.sender.transform, receive: t.receiver.transform };
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
        track = stream.getAudioTracks()[0];
        track.enabled = false;
        if (closed) {
            track.stop();
            return;
        }
        guard();
        m.localMediaStream = stream;
        track.onended = fail;
        track.onmute = () => {
            if (established) hold();
        };
        track.onunmute = () => {
            enqueue(recover);
        };
        t.receiver.track.onended = fail;
        await t.sender.replaceTrack(track);
        guard();
        const sdp = await gather(media);
        await send(caller ? 'offer' : 'answer', { id, sdp, key:seed });
    }

    async function receive({type, data}) {
        check(data.id === id);
        if (caller && phase === 'inviting' && type === 'accept') {
            remoteKey = readSeed(data.key);
            phase = 'waiting-answer';
            m._updateCallState({phase:'connecting'});
            return prepare();
        }
        if (!caller && phase === 'waiting-offer' && type === 'offer') remoteKey = readSeed(data.key);

        if (
            established &&
            ['hold', 'resume', 'restart-request', 'restart-offer', 'restart-answer'].includes(type)
        )
            return recoverySignal(type, data);
        if (phase === 'active' && type === 'authenticated') {
            if (epoch === null || data.epoch !== epoch) return;
            check(!peerAuthenticated);
            peerAuthenticated = true;
            return enableVoice();
        }
        check(data.sdp?.type === type && typeof data.sdp.sdp === 'string' &&
            data.sdp.sdp.match(/^m=/gm)?.length === 1 && /^m=audio /m.test(data.sdp.sdp));
        if (!caller && phase === 'waiting-offer' && type === 'offer') await prepare(data.sdp);
        else if (caller && phase === 'waiting-answer' && type === 'answer')
            await media.setRemoteDescription(data.sdp);
        else end();
        phase = 'active';
        deadline(15000);
    }

    function readSeed(key) {
        check(Array.isArray(key) && key.length === 32 && key.every(n => Number.isInteger(n) && n >= 0 && n < 256));
        const seed = Uint8Array.from(key);
        key.fill(0);
        return seed;
    }
    const api = {
        id, end,
        start() {
            const listen = (target, type, fn) => target.addEventListener(type, fn, {signal:events.signal});
            listen(document,'visibilitychange', () => {
                if (document.hidden) hold();
                else if (expires) enqueue(recover);
            });
            listen(window,'pagehide', () => end());
            listen(channel,'close', () => end(false));
            listen(channel,'error', fail);
            for (const type of ['connectionstatechange','iceconnectionstatechange'])
                listen(pc,type, () => checkConnection(pc));
            watchdog = setInterval(() => {
                try { guard(); if (established) intact(); } catch { fail(); }
            }, 500);
            deadline();
            m._updateCallState({active:true, phase:caller ? 'outgoing':'incoming', callId:id,
                sframe:true, micEnabled:true, cameraEnabled:false, withVideo:false, remoteHasVideo:false, error:null});
            if (caller) return enqueue(() => send('invite'));
        },
        accept() {
            return enqueue(async () => {
                check(!caller && phase === 'invited' && !document.hidden);
                phase = 'waiting-offer';
                m._updateCallState({phase:'connecting'});
                localKey = crypto.getRandomValues(new Uint8Array(32));
                await send('accept', {key:Array.from(localKey)});
            });
        },
        receive(packet) {
            if (packet.data?.id !== id) return;
            if (closed) {
                if (packet.type === 'end-ack' || packet.type === 'end') acknowledge?.();
                return;
            }
            if (packet.type === 'end-ack') return;
            if (packet.type === 'end') return end(false, null, true);
            return enqueue(() => receive(packet));
        },
        mute(value) {
            muted = !!value;
            if (track) track.enabled = false;
            try {
                guard();
                if (established && !expires && !muted && !document.hidden) {
                    intact();
                    check(peerAuthenticated && authenticatedReceiver);
                    track.enabled = true;
                }
                m._updateCallState({micEnabled:!muted});
            } catch { fail(); }
        },
    };
    return api;
}
