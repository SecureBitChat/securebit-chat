// Test-only transport adapter. Use production signed receipts over real SB3 channels.
import {createPeer} from '../../src/sb3/protocol.mjs';
import {bindChannel} from '../../src/sb3/channel.mjs';
import {GroupSession, GROUP_FRAMES, decodeEnvelope} from '../../src/group/GroupSession.js';
import {GROUP_PHASE} from '../../src/state/groupsStore.js';

const check=(ok,reason)=>{if(!ok)throw Error(reason)};
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
async function until(condition,label){
    for(let i=0;i<1200;i++){
        if(condition())return;
        await sleep(10);
    }
    throw Error(label);
}
async function connect(cleanup){
    const pcs=[0,1].map(()=>new RTCPeerConnection({iceServers:[]}));
    const peers=await Promise.all([createPeer(0),createPeer(1)]);
    const channels=[],links=[],chains=[new Map(),new Map()];
    cleanup.push(()=>{for(const x of [...links,...peers,...pcs])x?.close()});
    function attach(i,dc){
        channels[i]=dc;
        links[i]=bindChannel(peers[i],pcs[i],dc,i);
        // Count authenticated traffic by sending chain without logging headers.
        const send=dc.send.bind(dc);
        dc.send=packet=>{
            if(typeof packet==='string'){
                const {header,ciphertext}=JSON.parse(packet);
                const {dh,n}=JSON.parse(header);
                check(ciphertext && dh && n===(chains[i].get(dh)??0),'ratchet counter');
                chains[i].set(dh,n+1);
            }
            send(packet);
        };
    }
    attach(0,pcs[0].createDataChannel('SB3',{ordered:true}));
    pcs[1].ondatachannel=e=>attach(1,e.channel);
    for(const i of [0,1]){
        const pc=pcs[i];
        await pc.setLocalDescription(i?await pc.createAnswer():await pc.createOffer());
        await until(()=>pc.iceGatheringState==='complete','ICE');
        const text=await peers[i].write(pc.localDescription.sdp);
        check(text.startsWith('SB3:01:'),'unexpected suite');
        await pcs[1-i].setRemoteDescription(await peers[1-i].read(text));
    }
    await until(()=>[0,1].every(i=>pcs[i].connectionState==='connected'&&channels[i]?.readyState==='open'),'WebRTC');
    const [a,b]=await Promise.all(links.map(link=>link.begin()));
    check(a.code===b.code && /^\d{7}$/.test(a.code),'pair SAS');
    await Promise.all([links[0].confirm(b.code),links[1].confirm(a.code)]);
    await links[0].send('SB3 ready');
    check(await links[1].readMessage()==='SB3 ready','ratchet init');
    return {links,chains};
}

window.testGroup=async()=>{
    const cleanup=[],nodes=[],pairs=[];
    let stopped=false,failure,held=false;
    const healthy=()=>{if(failure)throw failure;return true};
    const gid=GroupSession.newId();
    try{
        for(let i=0;i<3;i++){
            const node={ports:new Map(),messages:[],receipts:[],held:null};
            node.group=new GroupSession({
                groupId:gid,name:'Test',isAdmin:i===0,subtle:crypto.subtle,
                send:async(sid,frame)=>{
                    if (held && i===2 && decodeEnvelope(frame).type===GROUP_FRAMES.RECEIPT) {
                        node.held=decodeEnvelope(frame);
                        return;
                    }
                    await node.ports.get(sid).send(JSON.stringify(frame));
                },
                emit:(event,data)=>{if(event==='message')node.messages.push(data);if(event==='receipt')node.receipts.push(data)}
            });
            nodes.push(node);
            cleanup.push(()=>node.group.destroy());
        }
        async function receive(node,other,sid,link){
            while(!stopped){
                const frame=JSON.parse(await link.readMessage());
                const inner=decodeEnvelope(frame);
                if(inner.type===GROUP_FRAMES.INVITE){
                    await node.group.acceptInvite(sid,frame);
                    continue;
                }
                const count=node.messages.length;
                await node.group.handleFrame(sid,frame);
                if(inner.type!==GROUP_FRAMES.MESSAGE)continue;
                const message=node.messages.at(-1);
                check(node.messages.length===count+1&&message.fp===other.group.selfFp&&
                    message.seq===inner.seq&&message.body===inner.body&&!message.relayed,'group verification');
            }
        }
        async function wire(i,j){
            const pair=await connect(cleanup);
            pairs.push(pair);
            const sid=i+'-'+j;
            for(const k of [0,1]){
                const node=nodes[k?j:i],other=nodes[k?i:j],link=pair.links[k];
                node.ports.set(sid,link);
                receive(node,other,sid,link).catch(e=>{if(!stopped)failure=e});
            }
            return sid;
        }
        const admin=nodes[0].group;
        await admin.init();
        await admin.invite([{sessionId:await wire(0,1),name:'Bob'},{sessionId:await wire(0,2),name:'Carol'}]);
        await until(()=>healthy()&&nodes.every(n=>n.group.phase===GROUP_PHASE.AWAITING_SAS),'group formation');
        check(nodes.every(n=>n.group.members.size===3&&n.group.sasCode===admin.sasCode)&&
            /^\d{7}$/.test(admin.sasCode),'group SAS');
        let blocked=false;
        try{await admin.sendText('premature')}catch(e){blocked=e.code==='not_ready'}
        check(blocked,'early send');
        nodes.forEach(n=>n.group.confirmSas());
        const sid=await wire(1,2);
        for(const i of [1,2])check(nodes[i].group.bindSession(nodes[3-i].group.selfFp,sid),'bind');
        async function exchange(node){
            const text=crypto.randomUUID(),seq=node.group.seq+1;

            const result=await node.group.sendText(text);
            check(result.seq===seq&&result.delivered===2,'fanout');
            await until(()=>healthy()&&node.receipts.some(r=>r.seq===seq && r.confirmed===(held?1:2)),'receipt');
            for(const target of nodes.filter(n=>n!==node)){
                await until(()=>healthy()&&target.messages.some(m=>m.body===text&&m.fp===node.group.selfFp),'body');
            }
        }
        for(let round=0;round<3;round++)for(const node of nodes)await exchange(node);
        check(nodes.every(n=>n.receipts.length===6&&n.messages.length===6),'receipt totals');
        const chains=pairs.flatMap(p=>p.chains.map(c=>c.size));
        check(chains.every(n=>n>=3),'DH rotation');
        held=true;
        await exchange(nodes[0]);
        await until(()=>healthy()&&nodes[2].held,'withheld receipt');
        const ack=nodes[2].held;
        for (const change of [{epoch:ack.epoch+1},{seq:ack.seq+1},{to:nodes[1].group.selfFp},
            {sig:(ack.sig[0]==='A'?'B':'A')+ack.sig.slice(1)}]) {
            await admin.handleFrame('0-2',{...ack,...change});
        }
        check(admin.pendingReceipts.get(admin.seq)?.waiting.size===1 && nodes[0].receipts.length===7,'missing receipt');
        await admin.handleFrame('0-2',ack);
        await admin.handleFrame('0-2',ack);
        check(!admin.pendingReceipts.has(admin.seq)&&nodes[0].receipts.length===8,'late or duplicate receipt');
        healthy();
        return {pairs:pairs.length,messages:9,receipts:18,chains,withheldReceiptPending:true};
    }finally{stopped=true;cleanup.reverse().forEach(fn=>fn())}
};
