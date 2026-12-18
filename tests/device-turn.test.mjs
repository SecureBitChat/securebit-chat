import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {deviceIssuer} from '../deploy/relay/device.mjs';
import {fetchDeviceTurn} from '../src/network/deviceTurn.js';
let time=Date.now(), count=0, last;
const env={SB_DEVICE_SECRET:randomBytes(32).toString('hex'),CF_TURN_ID:'fixture',
    CF_TURN_TOKEN:randomBytes(32).toString('hex'),SB_TURN_PREVIEW:'1'};
const issue=deviceIssuer(env,async()=>{count++;return {ok:true,json:async()=>({iceServers:[
    {urls:['turn:turn.cloudflare.com:3478?transport=udp'],username:'user',credential:'test'}]})}},()=>time);
globalThis.location=new URL('https://securebit.chat');
globalThis.fetch=async(url,opts)=>{
    const req={method:opts.method,url,headers:{'content-type':opts.headers['Content-Type'],
        host:location.host,origin:location.origin,'x-forwarded-proto':'https','x-device-ip':url.endsWith('/enroll')?'192.0.2.11':'192.0.2.12'}};
    const data=JSON.parse(opts.body);
    last={req,data};
    if (data.signature) {
        const bad = {...data,signature:randomBytes(64).toString('base64')};
        assert.equal((await issue(req,bad)).status,403);
    }
    const browser = globalThis.window;
    delete globalThis.window;
    const {status,body}=await issue(req,data).finally(()=>{globalThis.window = browser});
    return {ok:status===200,status,json:async()=>body};
};
assert.equal((await fetchDeviceTurn()).status,200);
assert.equal((await issue(last.req,last.data)).status,403);
assert.equal((await fetchDeviceTurn()).status,429);
time+=61000;
assert.equal((await fetchDeviceTurn()).status,200);
assert.equal(count,2);
assert.equal((await issue({...last.req,headers:{...last.req.headers,origin:'https://other.invalid'}},last.data)).status,403);
assert.equal((await deviceIssuer({})(last.req,last.data)).status,503);
console.log('Device enrollment, proof, replay, quota and origin OK');

const {prepareHostedIce} = await import('../src/network/turnCredentials.js');
const list = [{urls:'stun:stun.example.org'}];
globalThis.window = {SECUREBIT_ICE_SERVERS:list,SECUREBIT_MANAGED_TURN:true};
const custom = [{urls:'stun:custom.example.org'}];
await prepareHostedIce(custom);
assert.equal(count,2);
const originalNow = Date.now;
Date.now = () => time;
time += 61000;
await Promise.all([prepareHostedIce(list),prepareHostedIce(list)]);
assert.equal(count,3);
assert.equal(list.length,2);
assert.match(list[1].urls[0],/^turn:turn\.securebit\.chat:/);
await prepareHostedIce(list);
assert.equal(count,3);
time += 220000;
await prepareHostedIce(list);
assert.equal(count,4);
assert.equal(list.length,2);
time += 310000;
globalThis.fetch = async () => {throw Error('offline')};
await prepareHostedIce(list);
assert.deepEqual(list,[{urls:'stun:stun.example.org'}]);
Date.now = originalNow;
console.log('Hosted TURN, custom override, concurrent requests, renewal and outage OK');

let proofs = 0;
const challengeSet = new Set();
globalThis.fetch = async (url, options) => {
    if (url.endsWith('/enroll')) {
        const challenge = Date.now()+'.'+randomBytes(16).toString('hex')+'.'+randomBytes(32).toString('hex');
        return {ok:true,json:async()=>({challenge})};
    }
    challengeSet.add(JSON.parse(options.body).challenge);
    proofs++;
    return {status:403};
};
assert.equal((await fetchDeviceTurn()).status,403);
assert.equal(proofs,2);
assert.equal(challengeSet.size,2);
console.log('Proof retry uses one new challenge and stops on repeated rejection');
