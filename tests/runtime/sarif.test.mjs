// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';import assert from 'node:assert/strict';
import {mkdtemp,mkdir,readFile,writeFile,rm,access} from 'node:fs/promises';
import {tmpdir} from 'node:os';import {join,resolve} from 'node:path';
import {spawnSync} from 'node:child_process';
import {binary,launchEngine} from '../../scripts/engine-runtime.mjs';
import {exportFindings} from '../../apps/web/src/lib/export-findings.mjs';
import {invokeWithInput} from './process-input.mjs';
const fixture=name=>readFile(new URL('../fixtures/cipherlint/C19/'+name,import.meta.url));
const call=(args,input)=>{const p=invokeWithInput(binary,args,input,20000);assert.ifError(p.error);return p;};
const schema=process.env.C19_SARIF_SCHEMA??resolve('dist/c19-external-schema/sarif-schema-2.1.0.json');
function validate(wire,path=schema){const p=spawnSync('/usr/bin/python3',['scripts/validate-sarif.py','--schema',path],{input:wire,timeout:20000,maxBuffer:1048576,encoding:'utf8'});assert.ifError(p.error);return p;}
function official(wire){const p=validate(wire);assert.equal(p.status,0,p.stderr);assert.match(p.stdout,/C19_OFFICIAL_SARIF_SCHEMA_PASS/);process.stdout.write(p.stdout);}
test('C19 actual JSON and SARIF output pass official schema and browser parity across restart',async()=>{
 const root=await mkdtemp(join(tmpdir(),'c19-sarif-'));
 try{
  await mkdir(join(root,'src','tests'),{recursive:true});
  for(const n of ['unsafe.php','unsafe.py','weak.py','suppressed.py'])await writeFile(join(root,'src',n==='suppressed.py'?'tests':'',n),await fixture(n));
  const c=JSON.parse(await fixture('config.json'));c.rule_pack_digest=call(['findings-digest'],Buffer.alloc(0)).stdout.toString().trim();const cfg=Buffer.from(JSON.stringify(c)),args=['check-findings','--config','-','--root',root];
  const a=call(args,cfg),j=call([...args,'--format','json'],cfg),s=call([...args,'--format','sarif'],cfg);
  assert.ok([0,3].includes(a.status),a.stderr.toString());assert.equal(j.status,a.status);assert.deepEqual(j.stdout,a.stdout);assert.equal(s.status,a.status,s.stderr.toString());
  const v=JSON.parse(j.stdout),r=JSON.parse(s.stdout),run=r.runs[0],expected=JSON.parse(await fixture('expected.json'));
  assert.equal(r.version,expected.version);assert.equal(run.tool.driver.name,'CipherLint');assert.equal(run.results.length,v.findings.length);
  for(const id of expected.rule_ids)assert.ok(run.results.some(x=>x.ruleId===id),id);
  for(let i=0;i<v.findings.length;i++){const f=v.findings[i],x=run.results[i];assert.equal(x.partialFingerprints[expected.fingerprint_key],f.id);assert.equal(x.properties.stableFindingId,f.id);assert.equal(x.locations[0].physicalLocation.artifactLocation.uri,f.path);assert.equal(x.ruleId,f.rule_id);assert.equal(run.tool.driver.rules[x.ruleIndex].id,f.rule_id);assert.equal(x.relatedLocations.length,f.matched_facts.length);assert.equal(x.properties.remediation,f.remediation);assert.equal(x.properties.limitation,f.limitation);assert.equal(x.level,'error');}
  assert.ok(run.results.some(x=>x.suppressions?.[0].status===expected.suppression_status));assert.ok(!s.stdout.includes('synthetic-c18-secret')&&!s.stdout.includes('synthetic-c18-nonce')&&!s.stdout.includes(root));
  official(s.stdout);const browser=await exportFindings(j.stdout.toString(),'sarif');official(browser);delete run.tool.driver.version;assert.deepEqual(JSON.parse(browser),r);
  assert.equal(await exportFindings(j.stdout.toString(),'json'),j.stdout.toString());
  const bad=structuredClone(v);bad.findings[0].path='../escape.py';await assert.rejects(exportFindings(JSON.stringify(bad),'sarif'));
  const wrong=structuredClone(r);wrong.runs[0].results[0].level='critical';assert.equal(validate(JSON.stringify(wrong)).status,2);
  const invalid=structuredClone(r);delete invalid.runs[0].tool;assert.equal(validate(JSON.stringify(invalid)).status,2);
  assert.equal(validate(s.stdout,join(root,'missing-schema')).status,2);
  const corrupt=join(root,'corrupt-schema.json');await writeFile(corrupt,'{}');assert.equal(validate(s.stdout,corrupt).status,2);
  const accepted=join(root,'accepted.sarif');await writeFile(accepted,s.stdout);
  const e=launchEngine();try{assert.equal((await e.health()).runtimeReady,true);assert.deepEqual(call([...args,'--format','sarif'],cfg).stdout,s.stdout);}finally{assert.equal((await e.stop()).code,0)}
  assert.equal(call([...args,'--format','xml'],cfg).status,2);assert.equal(call([...args,'--format','sarif','--format','json'],cfg).status,2);assert.equal(call([...args,'--format','sarif'],Buffer.from('{')).status,2);assert.equal(call([...args,'--format','sarif','--cancel'],cfg).status,4);assert.deepEqual(await readFile(accepted),s.stdout);
  await writeFile(join(root,'src','invalid.py'),await fixture('invalid.py'));const partial=call([...args,'--format','sarif'],cfg);assert.equal(partial.status,3);assert.equal(JSON.parse(partial.stdout).runs[0].invocations[0].executionSuccessful,false);official(partial.stdout);
  for(const n of ['unsafe.php','unsafe.py','weak.py','invalid.py','tests/suppressed.py'])await rm(join(root,'src',n));await writeFile(join(root,'src','safe.py'),await fixture('safe.py'));
  const safe=call([...args,'--format','sarif'],cfg);assert.equal(safe.status,0);assert.equal(JSON.parse(safe.stdout).runs[0].results.length,0);official(safe.stdout);
  const marker=join(root,'executed');await writeFile(join(root,'src','marker.py'),'open('+JSON.stringify(marker)+', "w").write("unsafe")\n');call([...args,'--format','sarif'],cfg);await assert.rejects(access(marker));
 }finally{await rm(root,{recursive:true,force:true})}
});
