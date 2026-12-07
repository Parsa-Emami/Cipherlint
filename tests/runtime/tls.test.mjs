// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';import assert from 'node:assert/strict';
import {mkdtemp,mkdir,readFile,writeFile,rm,access} from 'node:fs/promises';
import {tmpdir} from 'node:os';import {join} from 'node:path';
import {binary} from '../../scripts/engine-runtime.mjs';
import {validateDomainContract} from '../../apps/web/src/lib/domain-contract.mjs';
import {invokeWithInput} from './process-input.mjs';
const fixture=name=>readFile(new URL('../fixtures/cipherlint/C17/'+name,import.meta.url));
const call=(args,input)=>{const p=invokeWithInput(binary,args,input,10000);assert.ifError(p.error);return p;};
test('C17 explicit TLS findings, suppression and local report validation',async()=>{
 const root=await mkdtemp(join(tmpdir(),'c17-tls-'));
 try{
  await mkdir(join(root,'src','tests'),{recursive:true});
  const digest=call(['tls-digest'],Buffer.alloc(0));assert.equal(digest.status,0);
  const c=JSON.parse(await fixture('config.json'));c.rule_pack_digest=digest.stdout.toString().trim();assert.match(c.rule_pack_digest,/^[0-9a-f]{64}$/);
  const cfg=Buffer.from(JSON.stringify(c)),args=['check-tls','--config','-','--root',root],expected=JSON.parse(await fixture('expected.json'));
  for(const [name,count] of Object.entries(expected.findings)){
   const file=join(root,'src',name==='suppressed.py'?'tests':'',name);
   await writeFile(file,await fixture(name));
   const p=call(args,cfg),v=JSON.parse(p.stdout);assert.equal(p.status,0,name+' '+p.stderr);assert.equal(v.coverage.finding_count,count,name);assert.equal(v.coverage.suppressed_count,expected.suppressed[name]??0);assert.equal(v.scan_performed,false);assert.equal(validateDomainContract('tls-verification',p.stdout.toString()).status,'valid');assert.deepEqual(p.stdout,call(args,cfg).stdout);
   if(count){v.files[0].findings.pop();assert.throws(()=>validateDomainContract('tls-verification',JSON.stringify(v)),e=>e.code==='invalid_contract');}
   await rm(file);
  }
  await writeFile(join(root,'src','unknown.py'),'import requests\nrequests.get(url, verify=flag)\n');
  const p=call(args,cfg);assert.equal(p.status,3);assert.equal(JSON.parse(p.stdout).coverage.unresolved,1);assert.equal(validateDomainContract('tls-verification',p.stdout.toString()).status,'valid');
  assert.equal(call([...args,'--cancel'],cfg).status,4);assert.equal(call(args,await fixture('config.json')).status,2);
  await rm(join(root,'src','unknown.py'));
  const marker=join(root,'executed');await writeFile(join(root,'src','marker.py'),'open('+JSON.stringify(marker)+', "w").write("unsafe")\n');call(args,cfg);await assert.rejects(access(marker));
 }finally{await rm(root,{recursive:true,force:true})}
});

test('C17 source-bound signed TLS evidence rejects tampering, signer substitution and replay',async()=>{
 const {generateKeyPairSync}=await import('node:crypto');
 const {digest,signProof,verifyProof,requiredSuites}=await import('../../scripts/runtime-proof.mjs');
 const root=await mkdtemp(join(tmpdir(),'c17-proof-'));try{
  await mkdir(join(root,'src'));const source=await fixture('unsafe.py');await writeFile(join(root,'src','unsafe.py'),source);
  const cfg=JSON.parse(await fixture('config.json'));cfg.rule_pack_digest=call(['tls-digest'],Buffer.alloc(0)).stdout.toString().trim();
  const p=call(['check-tls','--config','-','--root',root],Buffer.from(JSON.stringify(cfg)));assert.equal(p.status,0);assert.equal(JSON.parse(p.stdout).coverage.finding_count,2);
  const now=Date.now(),expected={commit:'a'.repeat(40),tree:'b'.repeat(40),source_identity:'sha256:'+'c'.repeat(64),revision:17};
  const {privateKey,publicKey}=generateKeyPairSync('ed25519');const trustedKey=publicKey.export({type:'spki',format:'pem'});
  const logs=new Map(requiredSuites.map(name=>[name,name==='runtime-integration'?p.stdout:Buffer.from('test-only '+name)]));
  const fixtures=new Map([['unsafe.py',source]]);
  const payload={schema_version:1,purpose:'ephemeral-runtime-ci',...expected,issued_at:now-1,expires_at:now+1000,suites:[...logs].map(([name,bytes])=>({name,exit_code:0,sha256:digest(bytes)})),fixtures:{'unsafe.py':digest(source)},scanner_ready:false};
  const proof=signProof(payload,privateKey),options={trustedKey,expected,now,logs,fixtures};const last=verifyProof(proof,options);assert.equal(last.revision,17);
  const altered=new Map(logs),bytes=Buffer.from(p.stdout);bytes[0]^=1;altered.set('runtime-integration',bytes);assert.throws(()=>verifyProof(proof,{...options,logs:altered}),/modified/);
  altered.delete('runtime-integration');assert.throws(()=>verifyProof(proof,{...options,logs:altered}),/missing/);
  const wrong=generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'});assert.throws(()=>verifyProof(proof,{...options,trustedKey:wrong}),/signature/);assert.throws(()=>verifyProof(proof,{...options,trustedKey:null}),/untrusted/);
  assert.throws(()=>verifyProof(proof,{...options,acceptedRevision:last.revision}),/replayed/);
  assert.throws(()=>verifyProof(signProof({...payload,revision:16},privateKey),options),/stale/);
  assert.throws(()=>verifyProof(signProof({...payload,expires_at:now-1},privateKey),options),/expired/);assert.equal(last.revision,17);
  assert.throws(()=>verifyProof(proof,{...options,fixtures:new Map()}),/missing fixture/);
 }finally{await rm(root,{recursive:true,force:true})}
});
