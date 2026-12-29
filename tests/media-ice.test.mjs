import {test} from 'node:test';
import assert from 'node:assert/strict';
import {gatherMedia} from '../src/network/sframe/mediaIce.mjs';

function simulate(events, relayOnly=true, policy='relay', complete=40000, abort=50000, iceServers=[]) {
    let time=0;
    const link={
        async setLocalDescription(){},
        getConfiguration:()=>({iceTransportPolicy:policy,iceServers}),
        get iceGatheringState(){return time>=complete?'complete':'gathering';},
        get localDescription(){return {toJSON:()=>({time,sdp:events.filter(([t])=>time>=t)
            .map(([t,type])=>'a=candidate:'+t+' 1 udp 1 192.0.2.1 1234 typ '+type+'\r\n').join('')})};}
    };
    return gatherMedia(link,relayOnly,()=>{if(time>=abort)throw Error('cancelled');},
        ()=>time,async()=>{time+=50;});
}
test('slow TURN endpoint does not hold up two usable relays',async()=>{
    assert.equal((await simulate([[550,'relay'],[2400,'relay']])).time,3150);
    assert.equal((await simulate([[550,'relay']])).time,2500);
});
test('wait for late relay and preserve direct-only gathering',async()=>{
    assert.equal((await simulate([[8000,'relay']])).time,8750);
    assert.equal((await simulate([[50,'host']],false,'all',5000)).time,5000);
});
test('fail closed on mixed candidates, missing relay, policy change or lost session',async()=>{
    await assert.rejects(simulate([[0,'relay'],[100,'host']]),/Relay required/);
    await assert.rejects(simulate([]),/No media/);
    await assert.rejects(simulate([[0,'relay']],true,'all'),/Relay required/);
    await assert.rejects(simulate([[50,'relay']],true,'relay',40000,1000),/cancelled/);
});

test('only a STUN-only configuration can finish early on a reflexive candidate',async()=>{
    const stun={urls:'stun:stun.example.org'};
    const mixed={urls:['stun:stun.example.org','turn:turn.example.org']};
    const candidates=[[100,'host'],[400,'srflx']];
    assert.equal((await simulate(candidates,false,'all',40000,50000,[stun])).time,2500);
    assert.equal((await simulate([...candidates,[6000,'relay']],false,'all',40000,50000,[mixed])).time,6750);
    assert.equal((await simulate([[100,'host']],false,'all',5000,50000,[stun])).time,5000);
    await assert.rejects(simulate(candidates,true,'relay',40000,50000,[stun]),/Relay required/);
});

test('restart waits for new ICE gathering when complete belongs to the old SDP', async () => {
    async function restart(mode) {
        let time = 0;
        const link = {
            currentLocalDescription: { sdp: 'old' },
            async setLocalDescription() {},
            getConfiguration: () => ({ iceTransportPolicy: 'relay' }),
            get iceGatheringState() {
                return mode !== 'empty' && time >= 50 && time < 300 ? 'gathering' : 'complete';
            },
            get localDescription() {
                const kind = mode === 'mixed' ? 'host' : 'relay';
                const sdp = time >= 200 && mode !== 'empty'
                    ? 'a=candidate:1 1 udp 1 192.0.2.1 1234 typ ' + kind + '\r\n' : '';
                return { toJSON: () => ({ sdp, time }) };
            },
        };
        return gatherMedia(link, true, () => {
            if (time > 1000 || (time && mode === 'lost')) throw Error('session lost');
        }, () => time, async () => { time += 50; });
    }
    assert.equal((await restart('normal')).time, 300);
    await assert.rejects(restart('empty'), /No media candidates/);
    await assert.rejects(restart('mixed'), /Relay required/);
    await assert.rejects(restart('lost'), /session lost/);
});
