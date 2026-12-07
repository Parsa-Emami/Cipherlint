// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';import assert from 'node:assert/strict';
import {mkdtemp,mkdir,readFile,writeFile,rm,access} from 'node:fs/promises';
import {tmpdir} from 'node:os';import {join} from 'node:path';
import {binary,launchEngine} from '../../scripts/engine-runtime.mjs';
import {validateFindingIdentities} from '../../apps/web/src/lib/domain-contract.mjs';
import {invokeWithInput} from './process-input.mjs';
const fixture=name=>readFile(new URL('../fixtures/cipherlint/C18/'+name,import.meta.url));
const call=(args,input)=>{const p=invokeWithInput(binary,args,input,20000);assert.ifError(p.error);return p;};
test('C18 actual four-family finding identity stability across restart and line edits',async()=>{
 const root=await mkdtemp(join(tmpdir(),'c18-findings-'));
 try{
  await mkdir(join(root,'src'));const names=['unsafe.py','unsafe.php','weak.py'];for(const n of names)await writeFile(join(root,'src',n),await fixture(n));
  const digest=call(['findings-digest'],Buffer.alloc(0));assert.equal(digest.status,0);
  const c=JSON.parse(await fixture('config.json'));c.rule_pack_digest=digest.stdout.toString().trim();assert.match(c.rule_pack_digest,/^[0-9a-f]{64}$/);
  const cfg=Buffer.from(JSON.stringify(c)),args=['check-findings','--config','-','--root',root];
  const a=call(args,cfg);assert.ok([0,3].includes(a.status),a.stderr.toString());const v=JSON.parse(a.stdout);assert.equal((await validateFindingIdentities(a.stdout.toString())).status,'valid');
  const expected=JSON.parse(await fixture('expected.json'));assert.equal(v.identity_version,expected.identity_version);for(const id of expected.required_rule_ids)assert.ok(v.findings.some(f=>f.rule_id===id),id);
  assert.equal(new Set(v.findings.map(f=>f.id)).size,v.findings.length);assert.equal(v.findings.filter(f=>f.rule_id==='tls-verification-disabled'&&f.path.endsWith('unsafe.py')).length,2);
  assert.ok(v.findings.every(f=>f.matched_facts.length&&f.limitation&&f.rule_version==='1'));assert.ok(!a.stdout.includes('synthetic-c18-secret')&&!a.stdout.includes('synthetic-c18-nonce'));
  for(let i=0;i<2;i++){const e=launchEngine();try{assert.equal((await e.health()).runtimeReady,true);assert.deepEqual(call(args,cfg).stdout,a.stdout);}finally{assert.equal((await e.stop()).code,0)}}
  const accepted=join(root,'accepted.json');await writeFile(accepted,a.stdout);
  assert.equal(call(args,Buffer.from('{')).status,2);assert.equal(call(args,await fixture('config.json')).status,2);assert.equal(call([...args,'--cancel'],cfg).status,4);
  assert.equal(call(['check-findings','--config','-','--root',join(root,'absent')],cfg).status,3);
  assert.deepEqual(await readFile(accepted),a.stdout);assert.deepEqual(call(args,cfg).stdout,a.stdout);
  for(const n of names){let s=(await fixture(n)).toString();s=n.endsWith('.php')?s.replace('<?php','<?php\n\n'):'\n\n'+s;await writeFile(join(root,'src',n),s);}
  const b=call(args,cfg),w=JSON.parse(b.stdout);assert.equal((await validateFindingIdentities(b.stdout.toString())).status,'valid');assert.deepEqual(w.findings.map(f=>f.id),v.findings.map(f=>f.id));assert.notDeepEqual(w.findings.map(f=>f.span),v.findings.map(f=>f.span));
  const bad=structuredClone(v);bad.findings[0].id='cl1-'+'0'.repeat(64);await assert.rejects(validateFindingIdentities(JSON.stringify(bad)),e=>e.code==='invalid_contract');
  const invalid=structuredClone(v);invalid.findings[0].matched_facts=[];await assert.rejects(validateFindingIdentities(JSON.stringify(invalid)),e=>e.code==='invalid_contract');
  const marker=join(root,'executed');await writeFile(join(root,'src','marker.py'),'open('+JSON.stringify(marker)+', "w").write("unsafe")\n');call(args,cfg);await assert.rejects(access(marker));
 }finally{await rm(root,{recursive:true,force:true})}
});
