// Personal chats and signed mesh dials have separate SB3 channels. Reserve
// a record prefix so pasted JSON in a personal message cannot become a command.
const prefix='\x1eG3:';
export const personalText=text=>text.startsWith('\x1e')?'\x1e'+text:text;
export const groupRecord=payload=>prefix+payload;
export function readRecord(text,route){
    if(!text.startsWith(prefix))return text.startsWith('\x1e\x1e')?text.slice(1):text;
    const frame=JSON.parse(text.slice(prefix.length));
    if(frame?.type!=='g_env'||typeof frame.gid!=='string')throw Error('Invalid group record');
    route(frame);
    return null;
}

export class VerifiedChats {
    links=new Map();
    next=0;
    add(channel,show,onChange,peerLabel='Peer'){
        const sessionId='sb3-'+crypto.randomUUID();
        const link={sessionId,name:peerLabel+' '+(++this.next),show,
            isConnected:()=>this.links.get(sessionId)===link,
            sendMessage:payload=>{
                if(!link.isConnected())throw Error('SB3 closed');
                return channel.send(groupRecord(payload));
            },
            remove:()=>{if(this.links.delete(sessionId))onChange(sessionId,false)}
        };
        this.links.set(sessionId,link);
        onChange(sessionId,true);
        return link;
    }
    candidates(){return [...this.links.values()].map(({sessionId:id,name})=>({id,name}))}
}

export function createMeshLink({gid,sessionId,factory,prepareIce,onFrame,onState,onDead}){
    let media;
    let pc,peer,channel,closed=false,ready=false,started=false,answerApplied=false;
    const check=ok=>{if(closed||!ok)throw Error('SB3 mesh unavailable')};
    const timeout=setTimeout(fail,45000);
    function close(){
        if(closed)return;
        closed=true;
        clearTimeout(timeout);
        channel?.close();peer?.close();pc?.close();
    }
    function fail(){
        if(closed)return;
        close();
        onState(sessionId,false);
        onDead(sessionId);
    }
    async function bind(dc,role){
        try{
            check(!channel);
            channel=peer.bind(dc);
            dc.addEventListener('close',fail);
            dc.addEventListener('error',fail);
            while(dc.readyState!=='open'||pc.connectionState!=='connected'){
                check(true);
                await new Promise(resolve=>setTimeout(resolve,20));
            }
            // Only GroupSession's signed offer/answer path can create this
            // link. Both commitments are vouched for by the confirmed roster.
            const {code}=await channel.begin();
            const session=await channel.confirm(code);
            if(!role)await channel.send('SB3 ready');
            else check(await channel.readMessage()==='SB3 ready');
            check(true);
            clearTimeout(timeout);
            const {mediaPort}=await import('./groupMedia.mjs');
            check(true);
            media=mediaPort(pc,channel,session,()=>ready&&!closed);
            ready=true;
            await onState(sessionId,true);
            while(!closed){
                const text=await channel.readMessage();
                if(media.receive(text))continue;
                check(readRecord(text,frame=>{
                    check(frame.gid===gid);
                    onFrame(sessionId,frame);
                })===null);
            }
        }catch{fail()}
    }
    async function start(role,offer){
        try{
            check(!started&&(!role||offer?.startsWith('SB3:01:')));
            started=true;
            const config=await prepareIce();
            const relay=config.iceTransportPolicy==='relay';
            check(!relay||config.iceServers.some(s=>[s.urls].flat().some(url=>/^turns?:/i.test(url))));
            pc=new RTCPeerConnection({...config,iceCandidatePoolSize:0});
            check(!relay||pc.getConfiguration?.().iceTransportPolicy==='relay');
            pc.addEventListener('connectionstatechange',()=>{
                if(['closed','failed','disconnected'].includes(pc.connectionState))fail();
            });
            peer=await factory(role,pc);
            if(closed){peer.close();throw Error('SB3 closed')}
            peer.signal.addEventListener('abort',fail,{once:true});
            pc.addEventListener('datachannel',e=>{
                if(!role||channel){e.channel.close();fail()}else bind(e.channel,role);
            });
            if(role)await pc.setRemoteDescription(await peer.read(offer));
            else bind(pc.createDataChannel('SB3',{ordered:true}),role);
            await pc.setLocalDescription(role?await pc.createAnswer():await pc.createOffer());
            for(let i=0;i<500&&pc.iceGatheringState!=='complete';i++){
                check(true);
                await new Promise(resolve=>setTimeout(resolve,20));
            }
            const sdp=pc.localDescription.sdp;
            const routes=sdp.split(/\r?\n/).filter(line=>line.startsWith('a=candidate:'));
            check(routes.length&&(!relay||routes.every(line=>line.includes(' typ relay'))));
            const text=await peer.write(sdp);
            check(text.startsWith('SB3:01:'));
            return text;
        }catch(e){close();throw e}
    }
    return {get media(){return media},sessionId,close,disconnect:close,isConnected:()=>ready&&!closed,
        createOffer:()=>start(0),createAnswer:text=>start(1,text),
        async acceptAnswer(text){
            try{
                check(!answerApplied&&text?.startsWith('SB3:01:'));
                answerApplied=true;
                await pc.setRemoteDescription(await peer.read(text));
            }catch(e){fail();throw e}
        },
        sendMessage(payload){check(ready);return channel.send(groupRecord(payload))}
    };
}
