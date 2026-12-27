import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {bindChannel} from './channel.mjs';
globalThis.window={document:{}};
const {createPeer}=await import('./protocol.mjs');
const {offer,answer}=JSON.parse(readFileSync(new URL('../fixtures/sdp-chrome.json',import.meta.url))).host_only;
class Channel extends EventTarget {
    label='SB3';
    ordered=true;
    readyState='open';
    send(data) {
        this.last=data;
        queueMicrotask(()=>this.remote.dispatchEvent(new MessageEvent('message',
            {data:typeof data==='string'?data:data.slice().buffer})));
    }
    close(){
        if(this.readyState==='closed')return;
        this.readyState='closed';
        this.dispatchEvent(new Event('close'));
        this.remote?.close();
    }
}
async function fixture(afterOffer=()=>{}){
    const left=new Channel(),right=new Channel();
    left.remote=right; right.remote=left;
    const a=await createPeer(0),b=await createPeer(1);
    const pc=()=>Object.assign(new EventTarget(),{connectionState:'connected'});
    const x=pc(),y=pc();
    x.localDescription={type:'offer',sdp:offer};
    const invite=await a.write(offer);
    afterOffer();
    y.remoteDescription=await b.read(invite);
    y.localDescription={type:'answer',sdp:answer};
    x.remoteDescription=await a.read(await b.write(answer));
    const l=bindChannel(a,x,left,0),r=bindChannel(b,y,right,1);
    const [u,v]=await Promise.all([l.begin(),r.begin()]);
    assert.ok(u.code===v.code);
    return {x,y,left,right,l,r,code:u.code};
}
const tick=()=>new Promise(resolve=>setTimeout(resolve,12));
test('holds one early confirmation until comparison and closes on invalid JSON',async()=>{
    const {l,r,left,code}=await fixture();
    const waiting=l.confirm(code);
    await tick();
    await assert.rejects(r.send('too early'));
    await r.confirm(code);await waiting;
    await l.send('valid');
    assert.equal(await r.readMessage(),'valid');
    const read=r.readMessage();
    left.send('{');
    await assert.rejects(read);
    await assert.rejects(r.send('late'));
});
for(const mode of ['duplicate','cancel','pc','channel']){
    test('pending confirmation fails on '+mode,async()=>{
        const {l,r,x,left,right,code}=await fixture();
        const pending=assert.rejects(l.confirm(code));
        await tick();
        if(mode==='duplicate')left.send(left.last);
        if(mode==='cancel')await assert.rejects(r.confirm('wrong'));
        if(mode==='pc'){x.connectionState='closed';x.dispatchEvent(new Event('connectionstatechange'))}
        if(mode==='channel')right.close();
        await pending;
        await assert.rejects(r.confirm(code));
    });
}
test('channel rejects pending read when the peer deadline fires',async t=>{
    t.mock.timers.enable({apis:['setTimeout']});
    let now=Date.now();
    t.mock.method(Date,'now',()=>now);
    // The answerer receives an offer about to expire. Even rounding up to a
    // whole minute leaves at most 110 seconds, well below a fresh 600s timer.
    const {l,code,left}=await fixture(()=>{now+=550000});
    const pending=assert.rejects(l.confirm(code));
    for(let i=0;i<200 && left.last[2]!==4;i++)await new Promise(resolve=>setImmediate(resolve));
    assert.equal(left.last[2],4);
    now+=110001;
    t.mock.timers.tick(110001);
    assert.equal(left.readyState,'closed');
    await pending;
    assert.equal(left.readyState,'closed');
});
test('a second data channel terminates the attempt without re-binding',async()=>{
    const {l,r,x,code,left}=await fixture();
    const extra=new Channel();
    x.dispatchEvent(Object.assign(new Event('datachannel'),{channel:extra}));
    assert.equal(extra.readyState,'closed');
    assert.equal(left.readyState,'closed');
    await assert.rejects(l.confirm(code));
    await assert.rejects(r.confirm(code));
});
