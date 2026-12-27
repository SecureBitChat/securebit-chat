// Exercise the local desktop core fixture. No network, files, or private output.
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
globalThis.window={document:{}};
const {createPeer}=await import('./protocol.mjs');
const sdp=JSON.parse(readFileSync(new URL('../fixtures/sdp-chrome.json',import.meta.url))).host_only;
function run(commands){
    const proc=spawnSync(process.argv[2],[],{
        input:commands.map(x=>JSON.stringify(x)).join('\n')+'\n',encoding:'utf8',timeout:15000
    });
    assert.equal(proc.status,0);
    const out=proc.stdout.split('\n').filter(s=>s.startsWith('RESULT ')).map(s=>JSON.parse(s.slice(7)));
    assert.equal(out.length,commands.length);
    return out;
}
const a=await createPeer(0), b=await createPeer(1);
try {
    const offer=await a.write(sdp.offer);
    await b.read(offer);
    const answer=await b.write(sdp.answer);
    const [old]=run([{cmd:'offer',sdp:sdp.offer}]);
    assert.ok(old.value.startsWith('SB2:'));
    const [control]=run([{cmd:'join',sdp:sdp.answer,offer:old.value}]);
    assert.ok(control.value.startsWith('SB2:'));
    const [join]=run([{cmd:'join',sdp:sdp.answer,offer}]);
    assert.equal(join.error,true);
    const [,apply]=run([{cmd:'offer',sdp:sdp.offer},{cmd:'answer',answer}]);
    assert.equal(apply.error,true);
    await assert.rejects((await createPeer(1)).read(old.value));
    await assert.rejects(a.read(control.value));
    console.log('SB2 control accepted. Desktop core and SB3 reject mixed offers and answers.');
} finally {a.close();b.close();}
