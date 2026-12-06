// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {mkdtemp,readFile,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {digest,signProof,verifyProof,requiredSuites} from '../../scripts/runtime-proof.mjs';
import {binary,launchEngine} from '../../scripts/engine-runtime.mjs';
const wire=await readFile(new URL('../fixtures/cipherlint/C06/report.json',import.meta.url));
const expectedFixture=JSON.parse(await readFile(new URL('../fixtures/cipherlint/C06/expected.json',import.meta.url)));
const now=Date.now();
const expected={commit:'a'.repeat(40),tree:'b'.repeat(40),source_identity:'sha256:'+'c'.repeat(64),revision:12};
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const trustedKey=publicKey.export({type:'spki',format:'pem'});
const logs=new Map(requiredSuites.map(x=>[x,Buffer.from('synthetic '+x)]));
const fixtures=new Map([['report.json',wire]]);
const payload={schema_version:1,purpose:'ephemeral-runtime-ci',...expected,issued_at:now-10,expires_at:now+1000,suites:[...logs].map(([name,b])=>({name,exit_code:0,sha256:digest(b)})),fixtures:{'report.json':digest(wire)},scanner_ready:false};
const proof=signProof(payload,privateKey);
const options={trustedKey,expected,now,logs,fixtures};
test('C06 signed proof accepts only matching expected revision and source',()=>{
 assert.equal(verifyProof(proof,options).revision,12);assert.equal(expectedFixture.scanner_ready,false);
 assert.throws(()=>verifyProof(proof,{...options,expected:{...expected,tree:'d'.repeat(40)}}),/wrong source/);
});
test('C06 changed byte and missing evidence rejected',()=>{
 const changed=new Map(logs);changed.set('rust',Buffer.from('different'));
 assert.throws(()=>verifyProof(proof,{...options,logs:changed}),/modified/);
 changed.delete('rust');assert.throws(()=>verifyProof(proof,{...options,logs:changed}),/missing/);
 assert.throws(()=>verifyProof({...proof,payload:proof.payload+' '},options),/invalid signature/);
 assert.throws(()=>verifyProof(signProof({...payload,suites:payload.suites.slice(1)},privateKey),options),/missing or failed suite/);
});
test('C06 wrong or missing trusted signer rejected',()=>{
 const wrong=generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'});
 assert.throws(()=>verifyProof(proof,{...options,trustedKey:wrong}),/invalid signature/);
 assert.throws(()=>verifyProof(proof,{...options,trustedKey:null}),/untrusted signer/);
});
test('C06 stale expired and replayed authority leaves last acceptance unchanged',()=>{
 const last=verifyProof(proof,options);
 for(const p of [{...payload,revision:11},{...payload,expires_at:now-1},payload]){
  assert.throws(()=>verifyProof(signProof(p,privateKey),{...options,acceptedRevision:last.revision}),/stale or replayed revision|expired/);
  assert.equal(last.revision,12);
 }
 assert.throws(()=>verifyProof(signProof({...payload,expires_at:now-1},privateKey),options),/expired/);
});
test('C06 changed fixture bytes and missing fixture evidence rejected',()=>{
 assert.throws(()=>verifyProof(proof,{...options,fixtures:new Map([['report.json',Buffer.from('wrong')]])}),/modified fixture/);
 assert.throws(()=>verifyProof(proof,{...options,fixtures:new Map()}),/missing fixture/);
});
function cli(args,input){return spawnSync(binary,args,{input,timeout:10000});}
test('C06 actual engine grammar health and CLI validated persistent report survive restart',async()=>{
 const parent=await mkdtemp(join(tmpdir(),'c06-integration-'));const store=join(parent,'store');
 try{
  for(let i=0;i<2;i++){const e=launchEngine();try{const h=await e.health();assert.deepEqual(h.grammars,['php','python']);assert.equal(h.scannerReady,false);}finally{assert.equal((await e.stop()).code,0);}}
  assert.equal(cli(['validate','result'],wire).status,0);
  const a=cli(['storage','put',store,'op','report'],wire);assert.equal(a.status,0,a.stderr.toString());
  const b=cli(['storage','put',store,'op','report'],wire);assert.equal(b.status,0);assert.deepEqual(JSON.parse(a.stdout),JSON.parse(b.stdout));
  const get=cli(['storage','get',store,'report']);assert.equal(get.status,0);assert.deepEqual(get.stdout,wire);
  const invalid=cli(['storage','put',store,'op2','other'],Buffer.from('{}'));assert.equal(invalid.status,2);
 }finally{await rm(parent,{recursive:true,force:true});}
});
test('C06 one modified stored byte fails closed without replacing accepted manifest',async()=>{
 const parent=await mkdtemp(join(tmpdir(),'c06-tamper-'));const store=join(parent,'store');
 try{
  const a=cli(['storage','put',store,'op','report'],wire);assert.equal(a.status,0,a.stderr.toString());
  const receipt=JSON.parse(a.stdout).receipt;const path=join(store,'blob-'+receipt.sha256);
  const manifest=await readFile(join(store,'manifest.json'));const b=await readFile(path);b[0]^=1;await writeFile(path,b);
  const bad=cli(['storage','get',store,'report']);assert.equal(bad.status,2);assert.match(bad.stderr.toString(),/corrupt_store/);
  assert.deepEqual(await readFile(join(store,'manifest.json')),manifest);
 }finally{await rm(parent,{recursive:true,force:true});}
});
