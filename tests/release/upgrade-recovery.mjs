// SPDX-License-Identifier: Apache-2.0
// Independent C35 preflight tests; not install/upgrade/storage acceptance.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash,generateKeyPairSync,sign } from 'node:crypto';
import { mkdtempSync,writeFileSync,rmSync,symlinkSync,readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { canonicalEvidence,verifyRelease } from '../../scripts/verify-release.mjs';
const expected=JSON.parse(readFileSync(new URL('../fixtures/cipherlint/C35/expected.json',import.meta.url),'utf8'));
test('C35 actual Ed25519 preflight rejects invalid authority and changed bytes',()=>{
  const dir=mkdtempSync(join(tmpdir(),'cipherlint-c35-'));
  try{
    const {privateKey,publicKey}=generateKeyPairSync('ed25519');
    const other=generateKeyPairSync('ed25519');
    const digest=b=>createHash('sha256').update(b).digest('hex');
    const bytes=Buffer.from('synthetic non-executable archive bytes');
    const now=10000;
    const v={archive_bytes:bytes.length,archive_sha256:digest(bytes),expires_at:now+100,issued_at:now-100,project:'CipherLint',revision:2,schema_version:1,source_commit:'a'.repeat(40),source_tree:'b'.repeat(40),target:'x86_64-unknown-linux-gnu'};
    const opts={archive:join(dir,'archive'),evidence:join(dir,'evidence'),signature:join(dir,'sig'),trustedKey:join(dir,'key'),trustedFingerprint:digest(publicKey.export({type:'spki',format:'der'})),minimumRevision:1,now};
    writeFileSync(opts.archive,bytes);writeFileSync(opts.trustedKey,publicKey.export({type:'spki',format:'pem'}));
    const publish=(payload=v,key=privateKey,raw=canonicalEvidence(payload))=>{writeFileSync(opts.evidence,raw);writeFileSync(opts.signature,sign(null,raw,key));};
    const check=(over,code)=>assert.throws(()=>verifyRelease({...opts,...over}),{message:expected[code]});
    publish();assert.equal(verifyRelease(opts).status,expected.valid);
    writeFileSync(opts.archive,Buffer.concat([Buffer.from('X'),bytes.subarray(1)]));check({},'tampered');writeFileSync(opts.archive,bytes);
    publish(v,other.privateKey);check({},'wrong_signature');
    publish();check({trustedFingerprint:'0'.repeat(64)},'wrong_signer');
    check({minimumRevision:2},'replay');check({minimumRevision:3},'replay');
    check({now:v.expires_at},'expired');check({now:v.issued_at-1},'expired');
    publish({...v,target:'wrong'});check({},'malformed');
    publish(v,privateKey,Buffer.from(canonicalEvidence(v).toString().replace('"revision":2','"revision":1,"revision":2')));check({},'malformed');
    publish();assert.throws(()=>verifyRelease({...opts,evidence:join(dir,'missing')}));
    const link=join(dir,'link');symlinkSync(opts.archive,link);assert.throws(()=>verifyRelease({...opts,archive:link}));
    assert.deepEqual(readFileSync(opts.archive),bytes);
  }finally{rmSync(dir,{recursive:true,force:true});}
});
