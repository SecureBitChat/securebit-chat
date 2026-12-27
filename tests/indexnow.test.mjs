import test from 'node:test';
import assert from 'node:assert/strict';
import {manifest,changed,verifyPage,notify} from '../scripts/deploy-fly.mjs';

const home='https://securebit.chat/',doc=home+'docs/',guide=home+'uk/p2p-chat/';
const a={digest:'a'.repeat(64)},b={digest:'b'.repeat(64)};
const before=manifest({[home]:a,'/docs/':a});
const after=manifest({[home]:{...a,date:'2026-12-23'},'/docs/':b,[guide]:a});
test('skip date stamps, include changed and new, merge pending once',()=>{
    assert.deepEqual(changed(before,after),[doc,guide]);
    assert.deepEqual(changed(after,after),[]);
    assert.deepEqual(changed(after,before,[guide,doc,doc]),[doc]);
});
test('reject private, foreign and noncanonical URLs',()=>{
    for (const url of [home+'?invite=test',home+'#key','//evil.example/',home+'assets/',home+'audio-lab/chat/',home+'api/',home+'../','https://elsewhere.example/',home+'app.js']) {
        assert.throws(()=>manifest({[home]:a,[url]:b}));
    }
});
test('reject wrong canonical and noindex, ignore script versions',()=>{
    const html='<title>Hi</title><link rel="canonical" href="'+doc+'"><body>Hello</body>';
    assert.equal(verifyPage(doc,html),verifyPage(doc,html+'<script>42</script>'));
    assert.throws(()=>verifyPage(doc,html.replace(doc,home)));
    assert.throws(()=>verifyPage(doc,'<meta name="robots" content="noindex">'+html));
});
test('submit one public batch and surface rate limits',async()=>{
    const key='a'.repeat(32);
    await notify([],key,()=>assert.fail());
    for(const status of [200,202])await notify([doc],key,async(url,opts)=>{
        assert.equal(url,'https://api.indexnow.org/indexnow');
        assert.deepEqual(JSON.parse(opts.body),{host:'securebit.chat',key,keyLocation:home+key+'.txt',urlList:[doc]});
        return {status};
    });
    await assert.rejects(notify([doc],key,async()=>({status:429})),/429/);
});
test('check internal destinations, including relative locale links and the unlisted preview',()=>{
    const base='<title>Guide</title><link rel="canonical" href="'+guide+'">';
    const page=href=>verifyPage(guide,base+'<a href="'+href+'">Test</a>',after);
    for(const href of ['/uk/audio-lab/chat/','../he/','/changelog']) assert.throws(()=>page(href),/Unknown internal link/);
    for(const href of ['/docs/#faq','/audio-lab/chat/','https://example.org/']) page(href);
});
