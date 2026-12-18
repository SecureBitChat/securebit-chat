import assert from 'node:assert/strict';
import {createHash, randomBytes} from 'node:crypto';
import {makeIssuer} from '../deploy/relay/issuer.mjs';
import {applyTurnCredentials,parseCredentialResponse} from '../src/network/turnCredentials.js';

let time=Date.now(),calls=0;
const grants=Array.from({length:11},()=>randomBytes(32).toString('hex'));
const cfg={TURN_PROVIDER:'cloudflare',CF_TURN_ID:'fixture',CF_TURN_TOKEN:randomBytes(24).toString('hex'),
    TURN_GRANTS_UNTIL:String(time+600000),
    TURN_GRANT_SHA256:grants.map(x=>createHash('sha256').update(x).digest('hex')).join(',')};
const req={method:'POST',url:'/api/turn-credentials',headers:{
    origin:'https://securebit.chat','x-forwarded-proto':'https','x-turn-grant':grants[0]}};
const remote=async()=>{
    calls++;
    return {ok:true,json:async()=>({iceServers:[{username:'opaque',credential:'temporary',
        urls:['turn:turn.cloudflare.com:3478?transport=udp','turns:turn.cloudflare.com:443?transport=tcp']}]})};
};
const issue=makeIssuer(cfg,remote,()=>time);
assert.equal((await makeIssuer({},remote)(req)).status,503);
for(const fields of [{origin:'https://other.invalid'},{'x-forwarded-proto':'http'},{'x-turn-grant':null},{'x-turn-grant':'a'.repeat(64)}])
    assert.equal((await issue({...req,headers:{...req.headers,...fields}})).status,403);
assert.equal((await issue({...req,method:'GET'})).status,403);
assert.equal(calls,0);
const {body,status}=await issue(req);
assert.equal(status,200);
assert.equal(JSON.stringify(body).includes(cfg.CF_TURN_TOKEN),false);
const parsed=parseCredentialResponse(body,time/1000);
assert(parsed);
const list=[{urls:'stun:stun.cloudflare.com:3478'},{urls:'turn:other.invalid'}];
assert(applyTurnCredentials(list,parsed));
assert.equal(list[1].credential,undefined);
assert.equal(list.length,3);
assert.equal(list[2].urls[0],'turn:turn.securebit.chat:3478?transport=udp');
assert.equal(list[2].urls[1],'turns:turn.cloudflare.com:443?transport=tcp');
assert.equal(parseCredentialResponse({...body,expires:0},time/1000),null);
assert.equal(parseCredentialResponse({...body,ttl:999},time/1000),null);
assert.equal(applyTurnCredentials(list,{...parsed,urls:['turn:other.invalid']}),false);
assert.equal((await issue(req)).status,429);
for(const token of grants.slice(1))await issue({...req,headers:{...req.headers,'x-turn-grant':token}});
assert.equal(calls,10);
time+=61000;
assert.equal((await issue(req)).status,200);
time+=300000;
assert.equal((await issue(req)).status,503);
assert.equal((await makeIssuer(cfg,async()=>{throw Error('network')})(req)).status,502);
console.log('Private TURN issuer and HTTPS policy, grants, quotas, expiry, transport and isolation OK');
