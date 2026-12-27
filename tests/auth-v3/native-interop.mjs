// Only synthetic, in-memory SB3 messages. Run with a local peer executable and args.
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
globalThis.window={document:{}};
const {createPeer}=await import('./protocol.mjs');
const fixtures=JSON.parse(readFileSync(new URL('../fixtures/sdp-chrome.json',import.meta.url)));
const proc=spawn(process.argv[2], process.argv.slice(3), {stdio:['pipe','pipe','inherit']});
const reader=createInterface({input:proc.stdout})[Symbol.asyncIterator]();
const timeout=setTimeout(()=>proc.kill(),180000);
const b64=bytes=>Buffer.from(bytes).toString('base64');
async function step(op,data,extra={},reject=false){
    proc.stdin.write(JSON.stringify({op,data,...extra})+'\n');
    for (;;) {
        const {value,done}=await reader.next();
        if(done)throw Error('Native client stopped during '+op);
        if(!value.startsWith('RESULT '))continue;
        const result=JSON.parse(value.slice(7));
        assert.ok((result===null)===reject,'unexpected result at '+op);
        return result;
    }
}
async function pair(role,fixture,invalid=''){
    const web=await createPeer(1-role);
    const {offer,answer}=fixtures[fixture];
    const local=role?answer:offer,remote=role?offer:answer;
    try{
        await step('start',null,{role});
        if(role){
            await step('read',await web.write(offer));
            await web.read(await step('write',answer));
        }else{
            await web.read(await step('write',offer));
            await step('read',await web.write(answer));
        }
        const pc={connectionState:'connected',localDescription:{type:role?'offer':'answer',sdp:remote},
            remoteDescription:{type:role?'answer':'offer',sdp:local}};
        const hello=await web.hello(pc);
        const native=async(op,bytes,extra={})=>Buffer.from(await step(op,bytes?b64(bytes):null,extra),'base64');
        const kem=await web.receiveHello(await native('hello',null,{local,remote,connected:true}));
        const proof=await web.receiveKem(await native('kem',hello));
        const sas=await web.receiveProof(await native('proof',kem));
        if(invalid==='proof'||invalid==='ecdsa'){
            proof[invalid==='ecdsa'?5:101]^=1;
            await step('verify',b64(proof),{},true);return;
        }
        assert.ok(sas===await step('verify',b64(proof)),'SAS mismatch');
        if(invalid==='early'){await step('encrypt','early',{},true);return}
        if(invalid==='sas'){await step('confirm','invalid',{},true);return}
        const tag=await web.confirm(sas);
        const chat=await web.finish(Buffer.from(await step('confirm',sas),'base64'));
        if(invalid==='tag'){tag[4]^=1;await step('finish',b64(tag),{},true);return}
        await step('finish',b64(tag));
        for(let i=0;i<3;i++){
            const text='привіт 🧪 '+i;
            const sendWeb=async()=>{
                const w=await chat.encrypt(text);
                assert.ok(await step('decrypt',w.ciphertext,{header:w.header})===text);
            };
            if(role)await sendWeb();
            const n=await step('encrypt','reply '+i);
            assert.ok(await chat.decrypt(n.header,n.ciphertext)==='reply '+i);
            if(!role)await sendWeb();
        }
        console.log('PASS native role',role,fixture,'mutual SAS, 3 round trips');
    }finally{
        web.close();
        if(invalid)await step('encrypt','late',{},true);
        await step('close');
    }
}
try{
    for(const fixture of ['host_only','turn_all'])for(const role of [0,1])await pair(role,fixture);
    for(const kind of ['proof','ecdsa','sas','early','tag'])await pair(1,'host_only',kind);
    for(const role of [0,1]){
        await step('start',null,{role});
        let legacy='SB2:';
        if(!role)await step('write',fixtures.host_only.offer);
        const a=await createPeer(0),b=await createPeer(1);
        try{
            const offer=await a.write(fixtures.host_only.offer);
            await b.read(offer);
            const target=role?offer:await b.write(fixtures.host_only.answer);
            legacy+=target.slice(7);
            await step('read',legacy,{},true);
            await step('read',target,{},true);
        }finally{a.close();b.close()}
    }
    console.log('PASS rejected SB2, invalid ECDSA and ML-DSA proofs, bad SAS, early text and invalid confirmation');
}finally{
    clearTimeout(timeout);
    proc.stdin.end();
    setTimeout(()=>proc.kill(),3000).unref();
}
