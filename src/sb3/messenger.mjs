// Only the mutually confirmed SB3 channel can write to SCTP. No legacy
// handshake, negotiation, or plaintext data channel is exposed to the UI.
import {mediaPort} from './groupMedia.mjs';
import {readRecord} from './groups.mjs';
const prefix='\x1eW3:';

export function attachMessenger(m,{channel,pc,role,session,chat,route,addParticipant,stop}) {
    if (!session?.canEncrypt || !chat.isConnected() || m.isVerified || m.dataChannel) throw Error('SB3 not ready');
    const live=()=>m._sb3===session && chat.isConnected() && pc.connectionState==='connected';
    const check=()=>{ if(!live() || !m.isVerified) throw Error('SB3 disconnected'); };
    async function write(kind,value){
        check();
        const record=prefix+JSON.stringify([kind,value]);
        if(new TextEncoder().encode(record).length>46000) throw Error('SB3 record too large');
        await channel.send(record);
        check();
        return true;
    }
    const dc={
        get readyState(){return live()?'open':'closed'},
        get bufferedAmount(){return channel.bufferedAmount},
        addEventListener:channel.addEventListener,
        removeEventListener:channel.removeEventListener,
        close:stop,
        send(data){
            check();
            const value=JSON.parse(data);
            if (typeof value?.type!=='string') throw Error('Invalid SB3 control');
            const sent=write('control',value);
            sent.catch(stop);
            return sent;
        }
    };
    Object.assign(m,{
        peerConnection:pc,dataChannel:dc,isInitiator:role===0,
        _handshakeMode:'sb3',_sb3:session,_ratchet:session,
        encryptionKey:session.keys.messageKey,macKey:session.keys.macKey,
        metadataKey:session.keys.metadataKey,sessionSalt:Array.from(session.salt),
        localVerificationConfirmed:true,remoteVerificationConfirmed:true,bothVerificationsConfirmed:true,
        groupLinkId:chat.sessionId,
        addParticipant:()=>{check();addParticipant(chat.sessionId)},
        sendSb3Text:msg=>write('text',{data:msg.data,meta:msg.meta}),
        sendSb3Audio:packet=>write(packet.data.video?'video':'audio',packet),
    });
    m._config.webrtc.sframeAudio=true;
    m.securityFeatures.hasPostQuantumKeyExchange=true;
    m.keyFingerprint=session.fingerprint;
    m.onKeyExchange(session.fingerprint);
    // Only the separate SFrame connection may carry media.
    pc.ontrack=event=>{event.track.stop();stop()};
    m._setVerifiedStatus(true,'MUTUAL_SAS_CONFIRMED');
    chat.media=mediaPort(pc,channel,session,()=>live() && m.isVerified);
    m.initializeFileTransfer();
    m.onVerificationStateChange({localConfirmed:true,remoteConfirmed:true,bothConfirmed:true});
    m.onStatusChange('verified');
    async function receive(){
        while(live()){
            const text=await channel.readMessage();
            check();
            if (chat.media.receive(text)) continue;
            if (!text.startsWith(prefix)){
                const body=readRecord(text,frame=>route(chat.sessionId,frame));
                if(body!==null) m.deliverMessageToUI(body,'received');
                continue;
            }
            const [kind,value]=JSON.parse(text.slice(prefix.length));
            if(kind==='text' && typeof value?.data==='string'){
                if(m._checkInboundRateLimit('ratchet_message'))
                    m.deliverMessageToUI(value.data,'received',value.meta);
            }else if(kind==='audio'||kind==='video'){
                if ((kind==='video') !== (value.data?.video===true)) continue;
                m._receiveAudioControl(JSON.stringify(value));
            }else if(kind==='control'){
                const {type,data}=value;
                if(m.fileTransferSystem?.isFileTransferMessage(value)){
                    await dc.onmessage({data:JSON.stringify(value)});

                }else if(type==='message_delete'||type==='message_receipt'){
                    if(typeof data?.messageId==='string'){
                        const fn=type==='message_delete'?m.onMessageDelete:m.onMessageDelivered;
                        fn?.(data.messageId.slice(0,64));
                    }
                }else if(type==='peer_disconnect')break;
            }
        }
    }
    receive().catch(()=>{}).finally(()=>{
        stop();
        if(m._sb3===session){
            m._sb3=null;
            m._protectedAudio?.end(false);
            if(m.isVerified)m.disconnect();
        }
    });
}
