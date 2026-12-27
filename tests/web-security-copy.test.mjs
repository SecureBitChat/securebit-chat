import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
const read = file => readFileSync(new URL('../'+file,import.meta.url),'utf8');
const site = JSON.parse(read('locales/site.json'));
for(const lang of site.locales) {
    const {ui,schema} = JSON.parse(read('locales/'+lang+'.json'));
    const shell = read((lang===site.defaultLocale?'':lang+'/')+'index.html');
    assert.match(schema.appDescription,/SB3.*SFrame/);
    for(const term of ['SB3','ML-KEM-1024','ML-DSA-87','Double Ratchet','AES-256-GCM','SFrame','DTLS-SRTP']) {
        assert.ok(shell.includes(term),lang+' page missing '+term);
        assert.ok(ui['roadmap.r11.features'].join(' ').includes(term) || ui['roadmap.r11.title'].includes(term),lang+' roadmap missing '+term);
    }
}
for(const file of ['README.md','doc/CALLS.md','doc/FAQ.md','doc/CRYPTOGRAPHY.md','doc/README.md']){
    const text=read(file);
    assert.match(text,/SFrame/);
    assert.doesNotMatch(text,/group calls are (unavailable|disabled)|calls are one-to-one only/i);
}
