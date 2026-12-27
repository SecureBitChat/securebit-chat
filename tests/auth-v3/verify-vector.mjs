// Independent reader. No SecureBit, WebCrypto or noble imports. Requires OpenSSL >= 3.5.
import {createHash,createHmac,createPublicKey,hkdfSync,verify} from 'node:crypto';
import {readFileSync,writeFileSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {execFileSync} from 'node:child_process';
import assert from 'node:assert/strict';
const v=JSON.parse(readFileSync(new URL('./vector.json',import.meta.url)));
const ctx=Buffer.from('SecureBit/SB3/01');
const from=s=>{
    const b=Buffer.from(s,'base64');
    assert.equal(b.toString('base64'),s);
    return b;
};
const hex=s=>Buffer.from(s,'hex');
assert.equal(v.profile,'SB3:01');
assert.ok(Number.isSafeInteger(v.now));
for(const part of [v.text,v.hello,v.kem,v.proof,v.syntheticKdf.tags])assert.equal(part.length,2);
const descriptors=v.text.map(s=>{
    assert.ok(s.startsWith('SB3:01:'));
    const bytes=Buffer.from(s.slice(7),'base64url');
    assert.equal('SB3:01:'+bytes.toString('base64url'),s);
    return bytes;
});
const hello=v.hello.map(from), kem=v.kem.map(from);
// Reconstruct exactly the synthetic profile in make-vectors.mjs, not a general SDP parser.
const shortHash=(label,bytes,n)=>createHash('sha384').update(ctx).update(label).update(bytes).digest().subarray(0,n);
for(const i of [0,1]){
    for(const [kind,bytes,length] of [[1,hello[i],4390],[2,kem[i],1572],[3,from(v.proof[i]),4727]]){
        assert.equal(bytes.length,length);
        assert.deepEqual(bytes.subarray(0,4),Buffer.of(3,1,kind,i));
    }
    assert.equal(hello[i][36],4);
    assert.equal(hello[i][133],4);
    const expiry=descriptors[i].subarray(2,5);
    const time=Date.UTC(2024,0,1)+expiry.readUIntBE(0,3)*60000;
    assert.ok(time>v.now && time<=v.now+660000);
    const ascii=s=>Buffer.concat([Buffer.of(s.length),Buffer.from(s)]);
    assert.deepEqual(descriptors[i],Buffer.concat([
        Buffer.of(2,i?0x65:0x60),expiry,
        i?shortHash('/offer',descriptors[0],8):Buffer.alloc(0),
        Buffer.from(Array.from({length:32},(_,j)=>i*32+j)),
        ascii('demo'+i),ascii('SyntheticOnlyPublicFixture'+i),
        Buffer.of(1,0,192,0,2,i+1,0x13,0x88),shortHash('/hello',hello[i],16)
    ]));
}
const digest=createHash('sha384').update(ctx).update('/transcript');
for(const f of [...descriptors,...hello,...kem]){
    const length=Buffer.alloc(2);
    length.writeUInt16BE(f.length);
    digest.update(length).update(f);
}
const hash=digest.digest();
assert.deepEqual(hash,from(v.hash));
const kdf=v.syntheticKdf;
assert.deepEqual(from(kdf.ikm),Buffer.from(Array.from({length:96},(_,i)=>i)));
const expand=(label,n)=>Buffer.from(hkdfSync('sha384',from(kdf.ikm),hash,Buffer.concat([ctx,Buffer.from(label)]),n));
assert.equal(String(expand('/sas',6).readUIntBE(0,6)%10000000).padStart(7,'0'),kdf.sas);
const dir=mkdtempSync(join(tmpdir(),'sb3-public-'));
try {
    for(const i of [0,1]){
        const h=hello[i], proof=from(v.proof[i]);
        const msg=Buffer.concat([ctx,Buffer.from('/proof'),Buffer.of(i),hash]);
        const spki=Buffer.concat([hex('3076301006072a8648ce3d020106052b81040022036200'),h.subarray(133,230)]);
        const key=createPublicKey({key:spki,format:'der',type:'spki'});
        assert.ok(verify('sha384',msg,{key,dsaEncoding:'ieee-p1363'},proof.subarray(4,100)));
        // RFC 9881 id-ml-dsa-87, absent parameters, raw 2592-byte public key.
        writeFileSync(join(dir,'pub.der'),Buffer.concat([hex('30820a32300b060960864801650304031303820a2100'),h.subarray(230,2822)]));
        writeFileSync(join(dir,'msg'),msg);
        writeFileSync(join(dir,'signature'),proof.subarray(100));
        execFileSync('openssl',['pkeyutl','-verify','-pubin','-inkey','pub.der','-keyform','DER',
            '-rawin','-in','msg','-sigfile','signature','-pkeyopt','hexcontext-string:'+ctx.toString('hex')],{cwd:dir});
        const tag=createHmac('sha384',expand('/confirm',48)).update(Buffer.of(3,1,4,i)).update(hash).digest();
        assert.deepEqual(tag,from(kdf.tags[i]));
    }
} finally {rmSync(dir,{recursive:true,force:true});}
console.log('Node and OpenSSL verified both public proofs, transcript, synthetic SAS and confirmation tags.');
