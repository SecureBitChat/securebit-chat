import assert from 'node:assert/strict';
import {once} from 'node:events';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {createIssuerServer} from '../deploy/relay/device.mjs';
import old from '../deploy/turn-credentials.js';
import {configureHostedTurn, startTurnCredentialRefresh} from '../src/network/turnCredentials.js';

const env = {SB_TURN_PREVIEW:'1',CF_TURN_ID:'demo',CF_TURN_TOKEN:'dummy',SB_DEVICE_SECRET:'fixture'};
for (const config of [env,{}, {...env,CF_TURN_TOKEN:''}]) {
    const logs=[];
    let calls=0;
    const server=createIssuerServer(config,()=>{calls++;throw Error()},s=>logs.push(s));
    server.listen(0,'127.0.0.1');
    await once(server,'listening');
    const url='http://127.0.0.1:'+server.address().port;
    try {
        const res=await fetch(url+'/ready');
        assert.equal(res.status,config===env?200:503);
        assert.deepEqual(await res.json(),{ready:config===env});
        assert.equal(calls,0);
        const bad=await fetch(url+'/audio-lab/api/turn-credentials',{method:'POST',body:'redacted'});
        assert.equal(bad.status,400);
    } finally {await new Promise(resolve=>server.close(resolve));}
    assert.deepEqual(logs,['turn-http {"issue-400":1}']);
}
for (const host of ['securebit.chat','securebit-chat.fly.dev']) {
    const legacy={variables:{host},headersOut:{},return(status,body){
        assert.equal(status,410);
        assert.equal(JSON.parse(body).error,'client_update_required');
        return status;
    }};
    assert.equal(old.handle(legacy),410);
    globalThis.window={location:{origin:'https://'+host},SECUREBIT_ICE_SERVERS:[{urls:'turn:old.example.org'}]};
    assert.equal(startTurnCredentialRefresh(),undefined);
    configureHostedTurn(window);
    assert.equal(window.SECUREBIT_MANAGED_TURN,true);
    assert(window.SECUREBIT_ICE_SERVERS.every(s=>s.urls.startsWith('stun:')));
    const list=window.SECUREBIT_ICE_SERVERS;
    configureHostedTurn(window);
    assert.equal(window.SECUREBIT_ICE_SERVERS,list);
}
const callbacks={};
const origin='https://securebit.chat';
const worker={self:{location:{origin},addEventListener:(name,cb)=>callbacks[name]=cb},URL,console,
    fetch:(req,opts)=>opts.cache};
runInNewContext(readFileSync('sw.js','utf8'),worker);
for(const path of ['/audio-lab/api/enroll','/audio-lab/chat/','/api/turn-credentials','/config/ice-servers.js?v=1']){
    let result;
    callbacks.fetch({request:{method:'GET',url:origin+path},respondWith:r=>result=r});
    assert.equal(result,path.startsWith('/config/')?'no-store':undefined);
}
assert.equal(runInNewContext('STATIC_CACHE',worker),'securebit-pwa-static-'+runInNewContext('SW_BUILD_VERSION',worker));
console.log('Readiness, credential-free probes, anonymous counters, retired API, hosted defaults and worker cache OK');
