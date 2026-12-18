import { Session, check } from './session.mjs';

import { labIce } from './ice.mjs';

let ice;
const $ = (id) => document.getElementById(id);
const audio = document.querySelector('audio');
const status = (text) => {
    $('status').textContent = text;
};
const supported = () =>
    isSecureContext &&
    typeof RTCRtpScriptTransform === 'function' &&
    typeof Worker === 'function' &&
    typeof TransformStream === 'function' &&
    crypto.subtle &&
    'transform' in RTCRtpSender.prototype &&
    'transform' in RTCRtpReceiver.prototype;
let closed = false,
    caller,
    pc,
    channel,
    session,
    media,
    worker,
    track,
    timer,
    id,
    localKey,
    remoteKey;
// Local diagnostics contain only state transitions, never keys, codes or media.
const trace = (name) => dispatchEvent(new CustomEvent('audio-lab-state', { detail: name }));
let retry;
let phase = 'idle',
    queue = Promise.resolve();
function end() {
    if (closed) return;
    closed = true;
    clearInterval(retry);
    trace('end');
    clearTimeout(timer);
    track?.stop();
    media?.close();
    worker?.terminate();
    pc?.close();
    ice = undefined;
    session?.dispose();
    audio.srcObject = null;
    localKey?.fill(0);
    remoteKey?.fill(0);
    for (const el of document.querySelectorAll('button,input,textarea,output')) {
        el.disabled = true;
        el.value = '';
    }
    status('Сеанс закрито. Для нового дзвінка оновіть сторінку та звірте новий код.');
}
function guard() {
    check(!closed && supported());
}
function enqueue(fn) {
    queue = queue
        .then(async () => {
            guard();
            await fn();
        })
        .catch(() => {
            trace('validation failed');
            end();
        });
}
function deadline(ms = 90000) {
    clearTimeout(timer);
    timer = setTimeout(end, ms);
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
    session.requireHybrid();
    const { t, send, receive } = endpoints;
    check(
        session.localConfirmed &&
            session.remoteConfirmed &&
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
    audio.srcObject = null;
    $('mute').disabled = true;
    $('resume').hidden = false;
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
    status('Захищений виклик призупинено. Перевіряємо з’єднання…');
}
function hold() {
    if (closed || localHold) return;
    pauseVoice();
    if (closed) return;
    trace('local hold');
    localHold = true;
    enqueue(() => session.send('hold', { id }));
}
function probe() {
    if (localHold || remoteHold || closed || !expires || epoch !== null) return;
    intact();
    if (!healthy(pc) || !healthy(media) || document.hidden || track.muted || restartPending) return;
    epoch = JSON.stringify(caller ? [localChallenge, remoteChallenge] : [remoteChallenge, localChallenge]);
    trace('probing');
    worker.postMessage(epoch);
}
async function recover() {
    if (closed || !expires) return;
    intact();
    if (document.hidden || track.muted || !healthy(pc) || !healthy(media) || restartPending) return;
    if (localHold) {
        trace('local resume');
        localHold = false;
        localChallenge = crypto.randomUUID();
        await session.send('resume', { id, challenge: localChallenge });
    }
    probe();
}
async function restartMedia() {
    if (restartPending || !healthy(pc)) return;
    intact();
    restartPending = true;
    if (!caller) return session.send('restart-request', { id });
    media.restartIce();
    const sdp = await gather(media);
    intact();
    await session.send('restart-offer', { id, sdp });
}
async function recoverySignal(type, data) {
    trace('peer ' + type);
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
    await media.setRemoteDescription(data.sdp);
    if (!caller) await session.send('restart-answer', { id, sdp: await gather(media) });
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
    link.onconnectionstatechange = link.oniceconnectionstatechange = () => checkConnection(link);
    return link;
}
async function gather(link) {
    await link.setLocalDescription();
    while (link.iceGatheringState !== 'complete') {
        guard();
        await new Promise((r) => setTimeout(r, 40));
    }
    guard();
    return link.localDescription.toJSON();
}
async function start(initiator) {
    check(phase === 'idle');
    phase = 'handshake';
    caller = initiator;
    $('offer').disabled = $('join').disabled = true;
    deadline();
    if (location.hostname === '127.0.0.1') {
        ice = { iceServers: [] };
    } else {
        ice = await labIce(document.body.dataset.ice);
    }
    pc = connection();
    channel = pc.createDataChannel('audio-lab', { negotiated: true, id: 0 });
    channel.onclose = channel.onerror = end;
    channel.onopen = () => enqueue(() => session._runSbq2KeyExchange());
    channel.onmessage = (e) => enqueue(() => handle(JSON.parse(e.data)));
    session = await Session.create(pc, channel, end);
    if (closed) return session.dispose();
    if (!caller) await session.adopt($('remote').value, false);
    await gather(pc);
    const descriptor = await session.describe(caller);
    guard();
    $('local').value = descriptor;
    $('finish').disabled = !caller;
    status('Передайте свій код підключення іншій стороні.');
}
async function confirm() {
    check(phase === 'sas' && !session.localConfirmed);
    session.confirm($('code').value);
    $('confirm').disabled = true;
    status('Очікування підтвердження співрозмовника');
    if (caller || session.remoteConfirmed) await session.send('confirm');
    ready();
}
function ready() {
    if (!session.localConfirmed || !session.remoteConfirmed) return;
    phase = 'ready';
    deadline();
    $('call').disabled = !caller;
    status(caller ? 'Обидва коди підтверджено. Можна почати дзвінок.' : 'Очікування запиту на дзвінок');
}
async function consent() {
    check(phase === (caller ? 'ready' : 'invited'));
    $('call').disabled = true;
    session.requireHybrid();
    check(session.localConfirmed && session.remoteConfirmed);
    deadline();
    localKey = crypto.getRandomValues(new Uint8Array(32));
    if (caller) id = crypto.randomUUID();
    phase = caller ? 'inviting' : 'waiting-offer';
    await session.send(caller ? 'invite' : 'accept', { id, key: Array.from(localKey) });
    status('Очікування захищеного аудіоканалу');
}
// Exchange encrypted silence first. A working inbound path alone must never
// release the microphone when the opposite direction has the wrong key.
let authenticatedReceiver,
    peerAuthenticated = false;
function enableVoice() {
    if (!authenticatedReceiver || !peerAuthenticated) return;
    guard();
    session.requireHybrid();
    check(phase === 'active' && track.readyState === 'live');
    intact();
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
    trace('voice enabled');
    expires = 0;
    established = true;
    $('resume').hidden = true;
    audio.srcObject = new MediaStream([authenticatedReceiver.track]);
    audio.play().catch(() => {
        if (!closed && !expires) {
            $('resume').hidden = false;
            status('Натисніть відтворення для звуку');
        }
    });
    deadline();
    track.enabled = !muted;
    $('mute').disabled = false;
    status('SFrame · Обидва напрямки перевірено');
}
async function prepare(offer) {
    session.requireHybrid();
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
    worker = new Worker('/worker.mjs', { type: 'module' });
    worker.onerror = worker.onmessageerror = end;
    const pending = new Set(['encrypt', 'decrypt']);
    const attached = new Promise((resolve) => {
        worker.onmessage = ({ data }) => {
            if (closed || data === 'closed') return end();
            if (data?.epoch !== undefined && data.epoch !== epoch) return;
            if (data?.type === 'alive' && peerAuthenticated && authenticatedReceiver && !expires)
                return deadline();
            if (data?.type === 'authenticated')
                return enqueue(async () => {
                    if (data.epoch !== epoch || epoch === null) return;
                    check(
                        phase === 'active' && receiver === t.receiver && media.getTransceivers().length === 1,
                    );
                    trace('verified frame');
                    authenticatedReceiver = receiver;
                    await session.send('authenticated', { id, epoch });
                    enableVoice();
                });
            if (pending.delete(data) && !pending.size) resolve();
        };
    });
    async function attach(endpoint, usage, seed, kid) {
        const base = await session.mediaBase(seed, id, kid);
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
    if (closed) {
        track.stop();
        return;
    }
    session.requireHybrid();
    track.enabled = false;
    track.onended = end;
    track.onmute = () => {
        trace('source muted');
        if (established) hold();
    };
    track.onunmute = () => {
        trace('source unmuted');
        enqueue(recover);
    };
    t.receiver.track.onended = end;
    await t.sender.replaceTrack(track);
    guard();
    const sdp = await gather(media);
    await session.send(caller ? 'offer' : 'answer', { id, sdp });
}
async function handle(packet) {
    if (phase === 'handshake') {
        await session.handshake(packet);
        guard();
        if (session._sbq2.completed) {
            phase = 'sas';
            $('sas').value = session.verificationCode;
            $('confirm').disabled = false;
            status('ECDH + ML-KEM-1024 · Звірте код');
        }
        return;
    }
    const { type, data } = await session.receive(packet);
    if (phase === 'sas' && type === 'confirm') {
        if (!caller && session.localConfirmed) await session.send('confirm');
        return ready();
    }
    if (
        (!caller && phase === 'ready' && type === 'invite') ||
        (caller && phase === 'inviting' && type === 'accept')
    ) {
        check(typeof data.id === 'string' && data.id.length === 36 && (!caller || id === data.id));
        id = data.id;
        check(
            Array.isArray(data.key) &&
                data.key.length === 32 &&
                data.key.every((n) => Number.isInteger(n) && n >= 0 && n < 256),
        );
        remoteKey = Uint8Array.from(data.key);
        if (!caller) {
            phase = 'invited';
            $('call').disabled = false;
            status('Вхідний захищений дзвінок. Прийняти?');
            return;
        }
        phase = 'waiting-answer';
        return prepare();
    }
    check(id && data.id === id);
    if (
        established &&
        ['hold', 'resume', 'restart-request', 'restart-offer', 'restart-answer'].includes(type)
    )
        return recoverySignal(type, data);
    if (phase === 'active' && type === 'authenticated') {
        if (epoch === null || data.epoch !== epoch) return;
        check(!peerAuthenticated);
        trace('peer verified frame');
        peerAuthenticated = true;
        return enableVoice();
    }
    check(data.sdp?.type === type);
    if (!caller && phase === 'waiting-offer' && type === 'offer') await prepare(data.sdp);
    else if (caller && phase === 'waiting-answer' && type === 'answer')
        await media.setRemoteDescription(data.sdp);
    else end();
    phase = 'active';
    deadline(10000);
}
$('offer').onclick = () => enqueue(() => start(true));
$('join').onclick = () => enqueue(() => start(false));
$('finish').onclick = () =>
    enqueue(async () => {
        check(caller && phase === 'handshake' && !session._sbq2.remoteDescriptor);
        $('finish').disabled = true;
        await session.adopt($('remote').value, true);
    });
$('confirm').onclick = () => enqueue(confirm);
$('call').onclick = () => enqueue(consent);
$('mute').onclick = () => {
    if (closed || !peerAuthenticated || !authenticatedReceiver) return;
    muted = !muted;
    track.enabled = !muted;
    $('mute').textContent = track.enabled ? 'Вимкнути мікрофон' : 'Увімкнути мікрофон';
};
$('end').onclick = end;
function background() {
    if (established) hold();
}
function foreground() {
    if (expires) enqueue(recover);
}
document.addEventListener('visibilitychange', () => (document.hidden ? background() : foreground()));
addEventListener('pagehide', (e) => (e.persisted ? background() : end()));
addEventListener('pageshow', foreground);
$('resume').onclick = () => {
    if (closed) return;
    if (expires) foreground();
    else if (audio.srcObject)
        audio
            .play()
            .then(() => ($('resume').hidden = true))
            .catch(() => {});
};
if (!supported()) {
    end();
    status('Посилений режим недоступний. Дзвінок заблоковано.');
}
