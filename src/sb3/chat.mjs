import {t} from '../i18n/index.js';
import {isSb3Qr} from './qr.mjs';
// SB3 invitation and mutual verification. Only the main messenger owns verified chats.
export function openSb3(factory, invitation, prepareIce, groups) {
    if (document.getElementById('sb3-chat')) return;
    const dialog=document.createElement('dialog');
    dialog.id='sb3-chat';
    dialog.style.cssText='box-sizing:border-box;width:min(94vw,480px);max-height:90dvh;padding:24px;color:var(--sb-text-1,#eee);background:var(--sb-bg-deep,#121212);border:1px solid #8886;border-radius:18px;font:inherit';
    document.body.append(dialog);
    let chat,scanner;
    async function stopScan(){
        const active=scanner;
        scanner=null;
        if(active)try{await active.stop()}catch{}
    }
    let pc, peer, channel, dead=false, timeout, status, compareCode;
    function element(tag,text,id,action) {
        const e=document.createElement(tag);
        if(id)e.id='sb3-'+id;
        e.textContent=text;
        e.style.cssText='display:block;box-sizing:border-box;width:100%;overflow-wrap:anywhere;margin:10px 0;font:inherit;color:inherit';
        if(tag==='textarea') {
            e.rows=3;
            e.style.cssText+=';background:transparent;border:1px solid #8887;border-radius:10px;padding:12px';
        }
        if(action) {
            e.style.cssText+=';font-weight:600;cursor:pointer;border-radius:12px;padding:12px;background:#fa9024;color:#171717;border:none';
            e.onclick=()=>Promise.resolve().then(action).catch(fail);
        }
        dialog.append(e);
        return e;
    }
    const button=(id,label,fn)=>element('button',label,id,fn);
    function reset(title) {
        stopScan();
        dialog.replaceChildren();
        const exit=button('close','×',()=>{stop();dialog.close()});
        exit.style.cssText='float:right;background:transparent;border:0;color:inherit;font-size:24px;cursor:pointer';
        element('strong','SB3 · 1:1').style.width='auto';
        status=element('p',title,'status');
    }
    function stop(){
        if(dead)return;
        dead=true;
        stopScan();
        chat?.remove();
        clearTimeout(timeout);
        window.removeEventListener('pagehide',stop);
        peer?.signal?.removeEventListener('abort',fail);
        // Close the ordered channel before ICE so SCTP can deliver its reset.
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
        reset('SB3 · '+t('err.setupError'));
        status.dataset.closed='true';
    }
    dialog.oncancel=stop;
    dialog.onclose=()=>{stop();dialog.remove()};
    window.addEventListener('pagehide',stop,{once:true});
    function check(){if(dead||!dialog.open)throw Error('SB3 closed')}
    async function confirm(role){
        dialog.querySelector('#sb3-confirm').disabled=true;
        const session=await channel.confirm(compareCode);
        compareCode=null;
        if(role===0)await channel.send('SB3 ready');
        else if(await channel.readMessage()!=='SB3 ready')throw Error('sync');
        check();
        clearTimeout(timeout);
        chat=groups.chats.add(channel,groups.show,groups.change,groups.peer);
        groups.adopt({channel,pc,role,session,chat,route:groups.route,addParticipant:groups.addParticipant,stop});
        dialog.onclose=null;
        dialog.close();
        dialog.remove();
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
            reset(t('sasv.desc'));
            element('strong',code,'sas').style.cssText+=';font-size:32px;letter-spacing:4px';
            button('confirm',t('sasv.match'),()=>confirm(role));
        }catch{fail()}
    }
    async function start(role,offer){
        if(pc)return;
        reset(t('status.connecting'));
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
        reset(role?t('handshake.sendAnswerTitle'):t('handshake.shareTitle'));
        const output=element('textarea','','descriptor');
        output.readOnly=true;output.value=descriptor;
        const qr=element('img','','qr');
        qr.hidden=true;
        qr.style.cssText='display:none;width:min(100%,260px);margin:auto';
        qr.alt=status.textContent;
        const loadQr=async()=>{if(!window.generateQRCode)await window.loadQrBundle()};
        loadQr().then(()=>window.generateQRCode(descriptor,{size:640,margin:4,errorCorrectionLevel:'M'}))
            .then(url=>{if(!dead && qr.isConnected && url){qr.src=url;qr.hidden=false;qr.style.display='block'}})
            .catch(()=>qr.remove());
        button('copy',t('action.copy'),async()=>{output.select();try{await navigator.clipboard.writeText(descriptor)}catch{document.execCommand('copy')}});
        if(!role){
            const reply=element('textarea','','answer');
            reply.placeholder=t('handshake.pasteAnswerPlaceholder');
            const reader=element('div','','reader');
            const scan=button('scan',t('qr.title'),async()=>{
                if(scanner){await stopScan();scan.textContent=t('qr.title');return}
                scan.disabled=true;
                try {
                    await loadQr();
                    if(dead||!reader.isConnected)return;
                    const active=new window.Html5Qrcode(reader.id);
                    scanner=active;
                    await active.start({facingMode:'environment'},{fps:10},text=>{
                        if(scanner!==active || !isSb3Qr(text))return;
                        reply.value=text;
                        stopScan();
                        scan.textContent=t('qr.title');
                    });
                    if(scanner!==active)await active.stop();
                    else scan.textContent=t('qr.scanning')+' ×';
                }catch{await stopScan();reply.focus()}
                finally{scan.disabled=false}
            });
            scan.style.background='transparent';
            scan.style.color='inherit';
            button('apply',t('intro.connect'),async()=>{
                const data=reply.value;
                reset(t('sasv.waitingPeer'));
                await pc.setRemoteDescription(await peer.read(data));
            });
        }
    }
    dialog.showModal();
    start(invitation===null?0:1,invitation).catch(fail);
}
