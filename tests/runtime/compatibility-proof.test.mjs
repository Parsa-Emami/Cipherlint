// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {digest,signProof,verifyProof,requiredSuites} from '../../scripts/runtime-proof.mjs';
test('C33 authenticated evidence replacement preserves last valid authority on every rejection',async()=>{
 const fixture=await readFile(new URL('../fixtures/cipherlint/C33/legacy-report.json',import.meta.url));
 const fixtures=new Map([['legacy.json',fixture]]),logs=new Map(requiredSuites.map(n=>[n,Buffer.from('C33 synthetic proof '+n)]));
 const {privateKey,publicKey}=generateKeyPairSync('ed25519'),trustedKey=publicKey.export({type:'spki',format:'pem'}),now=Date.now();
 const expected={commit:'a'.repeat(40),tree:'b'.repeat(40),source_identity:'sha256:'+'c'.repeat(64),revision:100};
 const base={schema_version:1,purpose:'ephemeral-runtime-ci',...expected,issued_at:now-100,expires_at:now+1000,suites:[...logs].map(([name,b])=>({name,exit_code:0,sha256:digest(b)})),fixtures:{'legacy.json':digest(fixture)},scanner_ready:false};
 const opts={trustedKey,expected,now,logs,fixtures};let accepted=verifyProof(signProof(base,privateKey),opts);const prior=accepted;
 const next={...base,revision:101},nextOpts={...opts,expected:{...expected,revision:101}};
 const update=(envelope,extra={})=>{const candidate=verifyProof(envelope,{...nextOpts,...extra,acceptedRevision:accepted.revision});accepted=candidate};
 const valid=signProof(next,privateKey),wrong=generateKeyPairSync('ed25519').privateKey;
 const badBytes=Buffer.from(fixture);badBytes[0]^=1;
 for(const [envelope,extra] of [[{...valid,payload:valid.payload+' '},{}],[valid,{fixtures:new Map([['legacy.json',badBytes]])}],[valid,{logs:new Map()}],[signProof(next,wrong),{}],[valid,{trustedKey:null}],[signProof({...next,expires_at:now-1},privateKey),{}],[signProof(base,privateKey),{expected}],[signProof({...base,revision:99},privateKey),{expected:{...expected,revision:99}}]]){
  assert.throws(()=>update(envelope,extra));assert.strictEqual(accepted,prior);
 }
 update(valid);assert.equal(accepted.revision,101);assert.throws(()=>update(valid),/stale or replayed/);assert.equal(accepted.revision,101);
 console.log('C33_EVIDENCE_REPLACEMENT_PASS');
});
