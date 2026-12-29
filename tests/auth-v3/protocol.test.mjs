import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
globalThis.window = { document: {} };
const {createPeer, readDescriptor, authMaterial, transcript, verifyProof} = await import('./protocol.mjs');
const {encodeDescriptor, toBase64Url} = await import('../../src/network/descriptor/sbq2.js');
const sdp = JSON.parse(readFileSync(new URL('../fixtures/sdp-chrome.json',import.meta.url))).turn_all;
const flip = (value, at=4) => {const b=value.slice(); b[at]^=1; return b;};
const pcs = [0,1].map(i=>({
    connectionState:'connected',
    localDescription:{type:i?'answer':'offer',sdp:i?sdp.answer:sdp.offer},
    remoteDescription:{type:i?'offer':'answer',sdp:i?sdp.offer:sdp.answer},
}));
async function pair(changeAnswer=x=>x) {
    const a = await createPeer(0), b = await createPeer(1);
    const offer = await a.write(sdp.offer);
    await b.read('  '+offer.slice(0,25)+'\n'+offer.slice(25)+' ');
    const answer = await b.write(sdp.answer);
    await a.read(changeAnswer(answer));
    return {a,b,offer,answer};
}
async function exchange(changeAnswer,changeCt=x=>x) {
    const {a,b,offer,answer}=await pair(changeAnswer);
    const hello=[await a.hello(pcs[0]),await b.hello(pcs[1])];
    const ct=[await a.receiveHello(hello[1]),await b.receiveHello(hello[0])];
    const proof=[await a.receiveKem(changeCt(ct[1])),await b.receiveKem(ct[0])];
    return {a,b,offer,answer,hello,ct,proof};
}
test('both signatures, mutual confirmation and real Double Ratchet in both directions',async()=>{
    const {a,b,proof}=await exchange();
    const x=await a.receiveProof(proof[1]), y=await b.receiveProof(proof[0]);
    assert.match(x,/^\d{7}$/);
    assert.ok(x===y);
    const left=await a.confirm(y), right=await b.confirm(x);
    const alice=await a.finish(right), bob=await b.finish(left);
    for (const [from,to] of [[alice,bob],[bob,alice]]) {
        const {header,ciphertext}=await from.encrypt('synthetic');
        assert.equal(await to.decrypt(header,ciphertext),'synthetic');
        await assert.rejects(to.decrypt(header,ciphertext));
    }
    a.close(); b.close();
});
for(const [name,offset] of [['version',0],['suite',1],['role',3],['ECDSA',4],['ML-DSA',100]]) {
    test('reject altered proof '+name+' and permanently close attempt',async()=>{
        const {a,b,proof}=await exchange();
        await assert.rejects(a.receiveProof(flip(proof[1],offset)));
        await assert.rejects(a.receiveProof(proof[1]));
        b.close();
    });
}
test('identity, nonce, ECDH and KEM keys are committed',async()=>{
    for(const i of [4,36,133,230,2822]){
        const {a,b}=await pair();
        await a.hello(pcs[0]);
        await assert.rejects(a.receiveHello(flip(await b.hello(pcs[1]),i)));
        b.close();
    }
});
test('refuse mismatched negotiated DTLS fingerprint',async()=>{
    const {a,b}=await pair();
    await assert.rejects(a.hello({...pcs[0],remoteDescription:{type:'answer',sdp:sdp.offer}}));
    b.close();
});
test('different ICE transcript or KEM ciphertext cannot verify',async()=>{
    const change=text=>{
        const d=readDescriptor(text,1).d;
        const fields={...d,ufrag:'test'};
        return 'SB3:01:'+toBase64Url(encodeDescriptor({...d,sdpFields:fields}));
    };
    for(const [aChange,cChange] of [[change,undefined],[undefined,flip]]){
        const {a,b,proof}=await exchange(aChange,cChange);
        await assert.rejects(a.receiveProof(proof[1]));
        await assert.rejects(b.receiveProof(proof[0]));
    }
});
test('SB3 rejects empty ICE routes on input and after local gathering',async()=>{
    const local=await createPeer(0);
    await assert.rejects(local.write(sdp.offer.replace(/^a=candidate:.*$/gm,'')));
    assert.ok(local.signal.aborted);
    const {a,b,offer,answer}=await pair();
    try {
        for(const [role,text] of [offer,answer].entries()){
            const d=readDescriptor(text,role).d;
            const raw=encodeDescriptor({...d,sdpFields:{...d,candidates:[]}});
            assert.throws(()=>readDescriptor('SB3:01:'+toBase64Url(raw),role));
        }
    } finally {a.close();b.close()}
});

test('reject expired, legacy, wrong suite, wrong role and stale answer',async()=>{
    const {a,b,offer,answer}=await pair();
    const expiry=readDescriptor(offer,0).d.expiresAtMs;
    assert.throws(()=>readDescriptor(offer,0,expiry));
    for(const text of [offer.replace('SB3:01:','SB2:'),offer.replace(':01:',':02:'),answer,offer+'=',offer.repeat(10)]){
        const target=await createPeer(1);
        await assert.rejects(target.read(text));
    }
    const fresh=await createPeer(0);
    await fresh.write(sdp.offer);
    await assert.rejects(fresh.read(answer));
    a.close();b.close();
});
test('wrong order, concurrent replay and cross-session replay fail closed',async()=>{
    const {a,b,proof}=await exchange();
    const fresh=await exchange();
    await assert.rejects(fresh.a.receiveProof(proof[1]));
    await assert.rejects(fresh.b.confirm('0000000'));
    const both=await Promise.allSettled([a.receiveProof(proof[1]),a.receiveProof(proof[1])]);
    assert.ok(both.every(r=>r.status==='rejected'));
    await assert.rejects(b.finish(new Uint8Array(52)));
});
test('wrong SAS, reflected or altered confirmation never release keys',async()=>{
    for(const mode of ['sas','reflection','tag']){
        const {a,b,proof}=await exchange();
        const sas=await a.receiveProof(proof[1]);
        await b.receiveProof(proof[0]);
        if(mode==='sas') await assert.rejects(a.confirm(sas==='0000000'?'0000001':'0000000'));
        else {
            const mine=await a.confirm(sas), theirs=await b.confirm(sas);
            await assert.rejects(a.finish(mode==='reflection'?mine:flip(theirs)));
        }
        b.close();
    }
});
test('SAS includes ECDH, both directional secrets and transcript hash',async()=>{
    const input=new Uint8Array(96), hash=new Uint8Array(48);
    const code=(await authMaterial(input,hash)).sas;
    for(const pos of [0,32,64]) assert.notEqual((await authMaterial(flip(input,pos),hash)).sas,code);
    assert.notEqual((await authMaterial(input,flip(hash))).sas,code);
});
test('published synthetic vector reproduces transcript, both proofs, SAS and tags',async()=>{
    const v=JSON.parse(readFileSync(new URL('./vector.json',import.meta.url)));
    const bytes=s=>Uint8Array.from(Buffer.from(s,'base64'));
    const desc=v.text.map((s,i)=>readDescriptor(s,i,v.now));
    const hello=v.hello.map(bytes), ct=v.kem.map(bytes);
    const h=new Uint8Array(await crypto.subtle.digest('SHA-384',transcript(desc.map(d=>d.bytes),hello,ct)));
    assert.deepEqual(h,bytes(v.hash));
    const {sas,confirmation}=await authMaterial(bytes(v.syntheticKdf.ikm),h);
    assert.equal(sas,v.syntheticKdf.sas);
    const digest=async(label,data)=>new Uint8Array(await crypto.subtle.digest('SHA-384',
        Uint8Array.of(...new TextEncoder().encode('SecureBit/SB3/01/'+label),...data)));
    assert.deepEqual(desc[1].d.bindingTag,(await digest('offer',desc[0].bytes)).slice(0,8));
    for(const i of [0,1]){
        assert.deepEqual(desc[i].d.commitment,(await digest('hello',hello[i])).slice(0,16));
        await verifyProof(i,hello[i],h,bytes(v.proof[i]));
        await assert.rejects(verifyProof(i,hello[i],flip(h),bytes(v.proof[i])));
        assert.ok(await crypto.subtle.verify('HMAC',confirmation,bytes(v.syntheticKdf.tags[i]),Uint8Array.of(3,1,4,i,...h)));
    }
});
test('refuse premature media binding and framing errors',async()=>{
    const {a,b}=await pair();
    await assert.rejects(a.hello({...pcs[0],connectionState:'connecting'}));
    await b.hello(pcs[1]);
    await assert.rejects(b.receiveHello(new Uint8Array(4391)));
    const other=await exchange();
    await assert.rejects(other.a.receiveProof(other.proof[1].slice(0,100)));
    await assert.rejects(other.b.receiveProof(other.proof[0].slice(0,4)));
});
test('explicit cancellation while waiting for verification is final',async()=>{
    const {a,b,proof}=await exchange();
    const code=await a.receiveProof(proof[1]);
    a.close();
    await assert.rejects(a.confirm(code));
    b.close();
});
test('replaying a consumed offer to a fresh responder in this runtime fails',async()=>{
    const {a,b,offer}=await pair();
    a.close();b.close();
    const next=await createPeer(1);
    await assert.rejects(next.read(offer));
});

test('a closed peer connection cancels confirmation, including without an event',async()=>{
    const pc = {...pcs[0]};
    const {a,b}=await pair();
    const left=await a.hello(pc),right=await b.hello(pcs[1]);
    const ka=await a.receiveHello(right),kb=await b.receiveHello(left);
    await a.receiveKem(kb);
    const code=await a.receiveProof(await b.receiveKem(ka));
    pc.connectionState='closed';
    await assert.rejects(a.confirm(code));
    pc.connectionState='connected';
    await assert.rejects(a.confirm(code));
    b.close();
});

test('serializes concurrent ratchet work and rejects stale handles',async()=>{
    const {a,b,proof}=await exchange();
    const x=await a.receiveProof(proof[1]),y=await b.receiveProof(proof[0]);
    const l=await a.confirm(y),r=await b.confirm(x);
    const one=await a.finish(r),two=await b.finish(l);
    const values=Array.from({length:8},(_,i)=>String(i));
    const packets=await Promise.all(values.map(v=>one.encrypt(v)));
    assert.deepEqual(packets.map(p=>JSON.parse(p.header).n),values.map(Number));
    assert.deepEqual(await Promise.all(packets.map(p=>two.decrypt(p.header,p.ciphertext))),values);
    const pending=one.encrypt('late');
    a.close(); b.close();
    await assert.rejects(pending);
    await assert.rejects(two.encrypt('late'));
});

test('expired in-flight attempt is terminal even after clock rollback',async t=>{
    const old=Date.now();
    const a=await createPeer(0);
    const pending=a.write(sdp.offer);
    t.mock.method(Date,'now',()=>old+700000);
    await assert.rejects(pending);
    Date.now.mock.restore();
    await assert.rejects(a.write(sdp.offer));
});

test('consumed offer cache rejects at capacity and frees expired entries',async t=>{
    // Separate module instance like a new tab. Never use the real clock for this vector.
    const isolated=await import('../../src/sb3/protocol.mjs?cache-test');
    const v=JSON.parse(readFileSync(new URL('./vector.json',import.meta.url)));
    const d=readDescriptor(v.text[0],0,v.now).d;
    let now=v.now;
    t.mock.method(Date,'now',()=>now);
    const accept=async n=>{
        const receiver=await isolated.createPeer(1);
        try{
            const commitment=new Uint8Array(16);
            new DataView(commitment.buffer).setUint32(0,n);
            const offer=encodeDescriptor({type:0,sdpFields:d,commitment,expiresAtMs:now+60000});
            await receiver.read('SB3:01:'+toBase64Url(offer));
        }finally{receiver.close()}
    };
    for(let n=0;n<256;n++)await accept(n);
    await assert.rejects(accept(256));
    now+=120001;
    await accept(256);
});

test('SB3 report follows the confirmed transport and never trusts capability flags alone',async()=>{
    const {EnhancedSecureCryptoUtils: Crypto}=await import('../../src/crypto/EnhancedSecureCryptoUtils.js');
    const {a,b,proof}=await exchange();
    const x=await a.receiveProof(proof[1]), y=await b.receiveProof(proof[0]);
    await a.confirm(y);
    const m={_handshakeMode:'sb3',securityFeatures:{hasPostQuantumKeyExchange:true},
        peerConnection:pcs[0],dataChannel:{readyState:'open'},isVerified:true,
        localVerificationConfirmed:true,remoteVerificationConfirmed:true,bothVerificationsConfirmed:true};
    const report=()=>Crypto.calculateSecurityLevel(m);
    assert.equal((await report()).score,0);
    const s=await a.finish(await b.confirm(x));
    Object.assign(m,{_sb3:s,_ratchet:s,keyFingerprint:s.fingerprint,
        encryptionKey:s.keys.messageKey,macKey:s.keys.macKey,metadataKey:s.keys.metadataKey});
    const ready=await report();
    assert.equal(ready.verificationResults.verifySignature.passed,true);
    assert.equal(ready.verificationResults.verifyPostQuantumKeyExchange.passed,true);
    assert.equal(ready.verificationResults.verifyPerfectForwardSecrecy.passed,true);
    assert.equal(JSON.stringify(ready).includes(s.fingerprint),false);
    m.getCallState=()=>({phase:'active',sframe:true,callId:'test'});
    assert.equal((await report()).verificationResults.SFrame.passed,false);
    m.remoteVerificationConfirmed=false;
    assert.equal((await report()).verificationResults.verifySASVerification.passed,false);
    m.peerConnection=pcs[1];
    assert.equal((await report()).score,0);
    m.peerConnection=pcs[0];
    const pending=report();
    a.close();b.close();
    assert.equal((await pending).score,0);
});
