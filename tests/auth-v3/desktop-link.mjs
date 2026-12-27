// Desktop JS and real core with an in-memory ordered transport and IPC shim.
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import {createSb3Link} from '../../../tauri/src/sb3.mjs';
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
for (const role of [0,1]) {
    const proc=spawn(process.argv[2],[],{stdio:['pipe','pipe','inherit']});
    const it=createInterface({input:proc.stdout})[Symbol.asyncIterator]();
    async function invoke(cmd,{request}){
        assert.equal(cmd,'sb3_step');
        proc.stdin.write(request+'\n');
        const {value}=await it.next();
        if(!value?.startsWith('RESULT ') || value==='RESULT null')throw Error('native rejection');
        return value.slice(7);
    }
    const channels=[new Channel(),new Channel()];
    channels[0].remote=channels[1];channels[1].remote=channels[0];
    const descriptions=[{type:'offer',sdp:offer},{type:'answer',sdp:answer}];
    const pcs=[0,1].map(i=>Object.assign(new EventTarget(),{connectionState:'connected',
        localDescription:descriptions[i],remoteDescription:descriptions[1-i],
        close(){this.connectionState='closed'}}));
    const web=await createPeer(1-role);
    const desktop=await createSb3Link(invoke,role,pcs[role]);
    try{
        const [a,b]=role?[web,desktop]:[desktop,web];
        await b.read(await a.write(offer));
        await a.read(await b.write(answer));
        const links=channels.map((ch,i)=>i===role?desktop.bind(ch):bindChannel(web,pcs[i],ch,i));
        const codes=await Promise.all(links.map(link=>link.begin()));
        assert.ok(codes[0].code===codes[1].code);
        await Promise.all(links.map((link,i)=>link.confirm(codes[i].code)));
        for(const i of [0,1]){
            await links[i].send('test');
            assert.equal(await links[1-i].readMessage(),'test');
        }
        pcs[role].connectionState='disconnected';
        pcs[role].dispatchEvent(new Event('connectionstatechange'));
        await assert.rejects(links[role].send('late'));
        console.log('PASS desktop adapter role',role,'including disconnect');
    }finally{desktop.close();web.close();proc.stdin.end()}
}
