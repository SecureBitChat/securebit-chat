// Media signalling is unicast inside the existing pairwise SB3 ratchet.
// GroupSession separately authenticates roster, epoch, START, JOIN and LEAVE.
import {createAudioCall, supportsSFrame} from '../network/sframe/audioCall.js';

const prefix='\x1eC3:';
export function supportsGroupMedia(video) {
    return supportsSFrame() && (!video || RTCRtpSender.getCapabilities('video')?.codecs
        .some(c=>c.mimeType.toLowerCase()==='video/vp8'));
}

export function mediaPort(pc, channel, session, connected) {
    const routes=new Map();
    const live=()=>connected() && session.canEncrypt && pc.connectionState==='connected';
    channel.addEventListener('close',()=>{
        for(const route of routes.values()) route.endCall();
        routes.clear();
    },{once:true});
    return {
        receive(text) {
            if(!text.startsWith(prefix))return false;
            const {scope,packet}=JSON.parse(text.slice(prefix.length));
            if(live()) routes.get(scope)?.receive(packet);
            return true;
        },
        open(runtime,call,sid,stream,network) {
            const {groupId,epoch,selfFp}=runtime;
            const other=call.participants.find(p=>p.sessionId===sid && !p.self)?.fp;
            if(!other || !stream || !network || !live())return null;
            const video=call.withVideo;
            const scope=JSON.stringify([groupId,epoch,call.callId,video,...[selfFp,other].sort()]);
            const dial=selfFp<other;
            const authorized=()=>live() && runtime.sasConfirmed && runtime.epoch===epoch &&
                runtime.call?.joined && runtime.call.callId===call.callId && runtime.call.withVideo===video &&
                runtime.members.get(other)?.sessionId===sid && runtime.call.participants.has(other) &&
                runtime.call.participants.has(selfFp) && routes.get(scope)===leg;
            let state={phase:'idle'}, listener, timer;
            const send=async packet=>{
                try {
                    if(!authorized()) throw Error('Inactive SB3 group call');
                    await channel.send(prefix+JSON.stringify({scope,packet}));
                } finally { packet.data?.key?.fill(0); }
            };
            const media={
                groupCapture:stream,groupScope:scope,authorized,
                _handshakeMode:'sb3',_sb3:session,_ratchet:session,sessionSalt:session.salt,
                peerConnection:pc,dataChannel:{
                    ...channel,get readyState(){return authorized()?'open':'closed'}
                },
                _buildPeerConnectionConfig:()=>network._buildPeerConnectionConfig(),
                _isRelayOnlyMode:()=>network._isRelayOnlyMode(),
                _hasTurnServer:()=>network._hasTurnServer(),
                _sendAudioControl:async (ratchet,packet,guard)=>{
                    guard?.();
                    if(ratchet!==session)throw Error('Session changed');
                    await send(packet);
                },
                _updateCallState(patch){
                    state={...state,...patch};
                    if(state.phase==='idle')state.phase='ended';
                    listener?.(state);
                }
            };
            function start(id) {
                clearTimeout(timer);
                media._protectedAudio=createAudioCall(media,id,dial,video);
                media._protectedAudio.start();
                if(!dial)media._protectedAudio.accept();
            }
            function fail(){
                leg.endCall();
                media._updateCallState({phase:'ended'});
            }
            const leg={
                protectedGroup:true,
                getCallState:()=>state,
                getRemoteMediaStream:()=>media.remoteMediaStream,
                addCallStateListener(fn){listener=fn;return ()=>{listener=null}},
                setMicEnabled:enabled=>media._protectedAudio?.mute(!enabled),
                setCameraEnabled:enabled=>media._protectedAudio?.camera(enabled),
                replaceVideoTrack:track=>media._protectedAudio?.flip(track),
                // Each side announces readiness only after local consent. Retry
                // covers different arrival orders of signed JOIN and pair setup.
                startCall(){
                    if(!authorized())return fail();
                    if(!dial || timer || media._protectedAudio)return;
                    let remaining=30;
                    const request=()=>{
                        if(!remaining-- || !authorized())return fail();
                        send({type:'request'}).catch(fail);
                    };
                    timer=setInterval(request,1000);
                    request();
                },
                receive(packet){
                    if(!authorized())return;
                    try {
                        if(media._protectedAudio)return media._protectedAudio.receive(packet);
                        if(state.phase!=='idle')return;
                        if(!dial && packet.type==='request')send({type:'ready'}).catch(fail);
                        if(dial && timer && packet.type==='ready')start(crypto.randomUUID());
                        if(!dial && packet.type==='invite' && packet.data?.video===video &&
                            /^[0-9a-f-]{36}$/.test(packet.data.id))start(packet.data.id);
                    } catch {fail()}
                },
                endCall(){
                    clearInterval(timer);
                    if(routes.get(scope)===leg)routes.delete(scope);
                    media._protectedAudio?.end(false);
                }
            };
            if(routes.has(scope))return null;
            routes.set(scope,leg);
            if(!authorized()){leg.endCall();return null}
            return leg;
        }
    };
}
