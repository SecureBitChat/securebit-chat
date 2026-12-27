// The React setup card owns every visible step. This controller owns only
// one attempt, bound to one session even while another chat is selected.
export function openSb3(factory, invitation, prepareIce, groups) {
    const role=invitation===null?0:1;
    let chat, pc, peer, channel, dead=false, timeout, compareCode, applied=false, confirmed=false;
    function stop(){
        if(dead)return;
        dead=true;
        chat?.remove();
        clearTimeout(timeout);
        window.removeEventListener('pagehide',fail);
        peer?.signal?.removeEventListener('abort',fail);
        const graceful=pc?.connectionState==='connected' && channel;
        channel?.close();
        peer?.close();
        if(graceful)setTimeout(()=>pc.close(),1200);
        else pc?.close();
        compareCode=null;
    }
    function fail(){
        if(dead)return;
        stop();
        groups.failed();
    }
    window.addEventListener('pagehide',fail,{once:true});
    function check(){if(dead)throw Error('SB3 closed')}
    async function confirm(code){
        check();
        if(confirmed || !compareCode || code!==compareCode)throw Error('SAS mismatch');
        confirmed=true;
        const session=await channel.confirm(compareCode);
        compareCode=null;
        if(role===0)await channel.send('SB3 ready');
        else if(await channel.readMessage()!=='SB3 ready')throw Error('sync');
        check();
        clearTimeout(timeout);
        chat=groups.chats.add(channel,groups.show,groups.change,groups.peer);
        groups.adopt({channel,pc,role,session,chat,route:groups.route,addParticipant:groups.addParticipant,stop});
    }
    async function begin(role,dc){
        try{
            if(channel){dc.close();throw Error('duplicate')}
            channel=peer.bind(dc);
            dc.addEventListener('close',fail);
            dc.addEventListener('error',fail);
            while(dc.readyState!=='open'||pc.connectionState!=='connected'){
                check();
                await new Promise(r=>setTimeout(r,20));
            }
            const {code}=await channel.begin();
            check();
            compareCode=code;
            groups.verify(code);
        }catch{fail()}
    }
    async function start(role,offer){
        if(pc)return;
        timeout=setTimeout(fail,600000);
        if(role && !/^SB3:01:/.test(offer.trim())) throw Error('SB3 required');
        const config=await prepareIce();
        check();
        const relayOnly=config.iceTransportPolicy==='relay';
        if(relayOnly && !config.iceServers.some(s=>[s.urls].flat().some(u=>/^turns?:/i.test(u)))) {
            throw Error('Relay unavailable');
        }
        pc=new RTCPeerConnection({...config,iceCandidatePoolSize:0});
        if(relayOnly && pc.getConfiguration?.().iceTransportPolicy!=='relay') throw Error('Relay policy unavailable');
        pc.addEventListener('connectionstatechange',()=>{
            if(['failed','disconnected','closed'].includes(pc.connectionState))fail();
        });
        peer=await factory(role,pc);
        if(dead){peer.close();return}
        peer.signal?.addEventListener('abort',fail,{once:true});
        pc.addEventListener('datachannel',e=>{
            if(role!==1||channel){e.channel.close();fail()}else begin(role,e.channel);
        });
        if(!role)begin(role,pc.createDataChannel('SB3',{ordered:true}));
        else await pc.setRemoteDescription(await peer.read(offer));
        await pc.setLocalDescription(role?await pc.createAnswer():await pc.createOffer());
        for(let n=0;n<500&&pc.iceGatheringState!=='complete';n++){
            check();await new Promise(r=>setTimeout(r,20));
        }
        check();
        const sdp=pc.localDescription.sdp;
        const candidates=sdp.split(/\r?\n/).filter(line=>line.startsWith('a=candidate:'));
        if(!candidates.length || (relayOnly && candidates.some(c=>!c.includes(' typ relay')))) {
            throw Error('No usable route');
        }
        const descriptor=await peer.write(sdp);
        check();
        groups.descriptor(descriptor);
        // QR is optional: copy/paste remains available if loading fails.
        try {
            if(!window.generateQRCode)await window.loadQrBundle();
            const url=await window.generateQRCode(descriptor,{size:640,margin:4,errorCorrectionLevel:'M'});
            if(!dead && !compareCode && url)groups.qr(url);
        }catch{}
    }
    Promise.resolve().then(()=>{check();return start(role,invitation)}).catch(fail);
    return {
        stop,
        async apply(answer){
            if(dead || role || applied || !peer)return;
            applied=true;
            try {await pc.setRemoteDescription(await peer.read(answer.trim()))}
            catch {fail()}
        },
        confirm:code=>confirm(code).catch(error=>{fail();throw error})
    };
}
