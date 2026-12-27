import test from 'node:test';
import assert from 'node:assert/strict';
import {VerifiedChats,personalText,groupRecord,readRecord,createMeshLink} from '../../src/sb3/groups.mjs';

test('reserved group records survive a personal text round trip without routing',()=>{
    const frame={type:'g_env',gid:'test'};
    const record=groupRecord(JSON.stringify(frame));
    for(const text of [JSON.stringify(frame),record,'\x1e'+record,'\x1e']){
        assert.equal(readRecord(personalText(text),()=>assert.fail('unexpected route')),text);
    }
    let received;
    assert.equal(readRecord(record,x=>received=x),null);
    assert.deepEqual(received,frame);
    assert.throws(()=>readRecord(groupRecord('{}'),()=>{}),/Invalid group/);
});

test('a replacement conversation never inherits an old route',()=>{
    const registry=new VerifiedChats();
    const add=()=>registry.add({send:()=>assert.fail('stale send')},()=>{},()=>{});
    const old=add();
    old.remove();
    const fresh=add();
    assert.notEqual(old.sessionId,fresh.sessionId);
    assert.throws(()=>old.sendMessage('test'),/closed/);
    assert.deepEqual(registry.candidates().map(x=>x.id),[fresh.sessionId]);
});

test('mesh refuses SB2 and a relay-only configuration without TURN',async()=>{
    let requests=0;
    const link=()=>createMeshLink({prepareIce:async()=>{
        requests++;
        return {iceTransportPolicy:'relay',iceServers:[{urls:'stun:example.invalid'}]};
    }});
    await assert.rejects(link().createAnswer('SB2:01:legacy'),/mesh unavailable/);
    assert.equal(requests,0);
    await assert.rejects(link().createOffer(),/mesh unavailable/);
    assert.equal(requests,1);
});
