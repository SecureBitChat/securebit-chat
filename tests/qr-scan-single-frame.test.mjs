import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {isSb3Qr} from '../src/sb3/qr.mjs';

const payload='A_z9-'.repeat(40);
assert.ok(isSb3Qr('SB3:01:'+payload));
for(const prefix of ['SB3:00:','SB2:','SB1:bin:','\x02',''])assert.ok(!isSb3Qr(prefix+payload));
assert.ok(!isSb3Qr('SB3:01:'));
const src=readFileSync(new URL('../src/app.jsx',import.meta.url),'utf8');
const scan=src.slice(src.indexOf('const handleQRScan = async'),src.indexOf('// Personal invitations'));
assert.match(scan,/if \(current\).*setAnswerInput\(scannedData\).*setOfferInput\(scannedData\)/s);
assert.match(scan,/current = isSb3Qr\(scannedData\)/);
assert.match(scan,/setShowQRScannerModal\(false\).*return true/s);
assert.doesNotMatch(scan,/qrChunksBufferRef|console\.log/);
