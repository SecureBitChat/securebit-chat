import QRCode from 'qrcode';
import QrScanner from 'qr-scanner';
import {createPeer,readDescriptor} from './protocol.mjs';

const check = value => { if (!value) throw Error('loopback assertion'); };
const until = async fn => {
    const start = performance.now();
    while (!fn()) {
        if (performance.now()-start > 12000) throw Error('WebRTC timeout');
        await new Promise(resolve=>setTimeout(resolve,10));
    }
};

async function checkQr(text) {
    for (const width of [512,720]) {
        const canvas=document.createElement('canvas');
        await QRCode.toCanvas(canvas,text,{errorCorrectionLevel:'M',width,margin:2});
        window.sbStage="qr";
        const result=await QrScanner.scanImage(canvas,{returnDetailedScanResult:true});
        check(result.data===text);
    }
}
async function manual(text, qr) {
    if (qr) await checkQr(text);
    const input=document.createElement('textarea');
    input.value = text.match(/.{1,55}/g).join('\r\n');
    return input.value;
}

import { bindChannel } from './channel.mjs';

export async function round(qr, nativeRole=-1, factory) {
    window.sbStage="create";
    const x=new RTCPeerConnection({iceServers:[]}), y=new RTCPeerConnection({iceServers:[]});
    let a,b;
    try {
        a=nativeRole===0?await factory(0,x):await createPeer(0);
        b=nativeRole===1?await factory(1,y):await createPeer(1);
        const left=x.createDataChannel('SB3');
        let right, r;
        const l=nativeRole===0?a.bind(left):bindChannel(a,x,left,0);
        y.addEventListener('datachannel',e=>{
            right=e.channel;
            r=nativeRole===1?b.bind(right):bindChannel(b,y,right,1);
        },{once:true});

        window.sbStage="gather-offer";
        await x.setLocalDescription(await x.createOffer());
        await until(()=>x.iceGatheringState==='complete');
        const offer=await a.write(x.localDescription.sdp);
        await y.setRemoteDescription(await b.read(await manual(offer,qr)));
        window.sbStage="gather-answer";
        await y.setLocalDescription(await y.createAnswer());
        await until(()=>y.iceGatheringState==='complete');
        const answer=await b.write(y.localDescription.sdp);
        await x.setRemoteDescription(await a.read(await manual(answer,qr)));
        window.sbStage="connect";
        window.sbIce=[x,y].map((pc,i)=>({
            raw:(pc.localDescription.sdp.match(/^a=candidate:/gm)||[]).length,
            kinds:readDescriptor(i?answer:offer,i).d.candidates.map(c=>c.kind)
        }));
        await until(()=>left.readyState==='open' && right?.readyState==='open' &&
            x.connectionState==='connected' && y.connectionState==='connected');
        window.sbStage='proof';
        const [first,second]=await Promise.all([l.begin(),r.begin()]);
        check(first.code===second.code);
        window.sbStage='confirm';
        await Promise.all([l.confirm(second.code), (async()=>{
            await new Promise(resolve=>setTimeout(resolve,80));
            await r.confirm(first.code);
        })()]);
        window.sbStage='ratchet';
        for(const [from,to] of [[l,r],[r,l]]) {
            await Promise.all(['alpha','beta'].map(text=>from.send(text)));
            for(const value of ['alpha','beta'])check(await to.readMessage()===value);
        }
        l.close(); r.close();
        return {offer:offer.length,answer:answer.length,ms:[first.ms,second.ms]};
    } finally {await Promise.all([a?.close(),b?.close()]);x.close();y.close();}
}

window.runSB3=async (count,fixtures)=>{
    const sizes={};
    for(const [name,sdp] of Object.entries(fixtures)){
        window.sbStage="create";
        const a=await createPeer(0), b=await createPeer(1);
        try {
            const offer=await a.write(sdp.offer);
            await b.read(await manual(offer,true));
            const answer=await b.write(sdp.answer);
            await a.read(await manual(answer,true));
            sizes[name]=[offer.length,answer.length];
        } finally {a.close();b.close();}
    }
    const rows=[];
    for(let i=0;i<count;i++) rows.push(await round(i===0));
    const sorted=rows.flatMap(r=>r.ms).sort((a,b)=>a-b);
    const pct=q=>Number(sorted[Math.ceil(q*sorted.length)-1].toFixed(2));
    const range=key=>[Math.min(...rows.map(r=>r[key])),Math.max(...rows.map(r=>r[key]))];
    return {rounds:rows.length,offer:range('offer'),answer:range('answer'),
        sizes,qr:'M 512/720',proofMs:{n:sorted.length,p50:pct(.5),p95:pct(.95)}};
};

// A second local browser supplies the other endpoint. Controller only emulates
// manual paste, an independent comparison for synthetic peers and a close barrier.
window.crossSB3=async (side,count)=>{
    const rows=[];
    for(let index=0;index<count;index++){
        const role=side^(index%2);
        const exchange=async (phase,data)=>{
            const r=await fetch(location.pathname+'/pair/'+index+'/'+phase+'/'+side,
                {method:'POST',body:data,credentials:'omit'});
            check(r.ok);
            return r.text();
        };
        const peer=await createPeer(role),pc=new RTCPeerConnection({iceServers:[]});
        let channel,link;
        const attach=ch=>{channel=ch;link=bindChannel(peer,pc,ch,role)};
        try{
            window.sbStage='gather';
            if(role){
                pc.addEventListener('datachannel',e=>attach(e.channel),{once:true});
                const invite=await exchange('offer','');
                await pc.setRemoteDescription(await peer.read(await manual(invite,index===0)));
            }else attach(pc.createDataChannel('SB3'));
            await pc.setLocalDescription(role?await pc.createAnswer():await pc.createOffer());
            await until(()=>pc.iceGatheringState==='complete');
            const text=await peer.write(pc.localDescription.sdp);
            window.sbIce=readDescriptor(text,role).d.candidates.map(c=>c.kind);
            if(role)await exchange('answer',text);
            else{
                await exchange('offer',text);
                const answer=await exchange('answer','');
                await pc.setRemoteDescription(await peer.read(await manual(answer,index===0)));
            }
            window.sbStage='connect';
            await until(()=>channel?.readyState==='open' && pc.connectionState==='connected');
            window.sbStage='proof';
            const {code,ms}=await link.begin();
            window.sbStage='comparison';
            check(await exchange('compare',code)==='equal');
            if(role)await new Promise(resolve=>setTimeout(resolve,120));
            await link.confirm(code);
            window.sbStage='chat';
            for(const sender of [0,1]){
                if(role===sender)await Promise.all(['a','b'].map(value=>link.send(value)));
                else for(const value of ['a','b'])check(await link.readMessage()===value);
            }
            await exchange('complete','ok');
            rows.push(ms);
        }finally{link?.close();peer.close();pc.close();}
    }
    return {rounds:rows.length};
};

// Diagnostic ICE control only. Never transmit a message or retry a failed SB3 attempt.
window.checkLocalIce=async ()=>{
    const a=new RTCPeerConnection({iceServers:[]}),b=new RTCPeerConnection({iceServers:[]});
    try {
        const ch=a.createDataChannel('ice-control');
        await a.setLocalDescription(await a.createOffer());
        await until(()=>a.iceGatheringState==='complete');
        await b.setRemoteDescription(a.localDescription);
        await b.setLocalDescription(await b.createAnswer());
        await until(()=>b.iceGatheringState==='complete');
        await a.setRemoteDescription(b.localDescription);
        let opened=true;
        try {await until(()=>ch.readyState==='open')}catch{opened=false}
        return {opened,ice:[a.iceConnectionState,b.iceConnectionState]};
    }finally{a.close();b.close()}
};
