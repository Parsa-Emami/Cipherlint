// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';import assert from 'node:assert/strict';
import {mkdtemp,mkdir,readFile,writeFile,rm,access} from 'node:fs/promises';
import {tmpdir} from 'node:os';import {join} from 'node:path';
import {binary,launchEngine} from '../../scripts/engine-runtime.mjs';
import {validateBaselineEvaluation} from '../../apps/web/src/lib/domain-contract.mjs';
import {invokeWithInput} from './process-input.mjs';
const fixture=n=>readFile(new URL('../fixtures/cipherlint/C20/'+n,import.meta.url));
const call=(args,input)=>{const p=invokeWithInput(binary,args,input,20000);assert.ifError(p.error);return p;};
test('C20 actual baseline expiry, changed source and recovery without hiding findings',async()=>{
 const root=await mkdtemp(join(tmpdir(),'c20-baseline-'));try{
 await mkdir(join(root,'src','tests'),{recursive:true});const path=join(root,'src','unsafe.py'),source=await fixture('unsafe.py');await writeFile(path,source);
 const expected=JSON.parse(await fixture('expected.json')),config=JSON.parse(await fixture('config.json'));config.rule_pack_digest=call(['findings-digest'],Buffer.alloc(0)).stdout.toString().trim();
 const args=['check-findings','--config','-','--root',root,'--baseline'],input={schema_version:'1',config,key:expected.key,entries:[]};
 const run=async (v=input,code=0)=>{const p=call(args,Buffer.from(JSON.stringify(v)));assert.equal(p.status,code,p.stderr.toString());assert.equal((await validateBaselineEvaluation(p.stdout.toString())).status,'valid');assert.ok(!p.stdout.includes(expected.key));return JSON.parse(p.stdout);};
 const snapshot=await run(),f=snapshot.report.findings[0],mac=snapshot.baseline.decisions[0].content_mac;
 assert.equal(f.rule_id,expected.rule_id);assert.equal(snapshot.baseline.active_count,1);assert.equal(snapshot.baseline.decisions[0].status,'active');
 const entry={finding_id:f.id,pack_digest:f.pack_digest,content_mac:mac,rationale:'Reviewed temporary exception',expires_at:snapshot.baseline.evaluated_at+3600};
 input.entries=[entry];const accepted=await run();assert.equal(accepted.baseline.suppressed_count,1);assert.equal(accepted.report.findings.length,1);
 const saved=join(root,'accepted.json');await writeFile(saved,JSON.stringify(input));const old=await readFile(saved);
 const e=launchEngine();try{assert.equal((await e.health()).runtimeReady,true);const next=await run(JSON.parse(old));assert.deepEqual(next.baseline.decisions,accepted.baseline.decisions);}finally{assert.equal((await e.stop()).code,0)}
 const expired=await run({...input,entries:[{...entry,expires_at:snapshot.baseline.evaluated_at}]});assert.equal(expired.baseline.decisions[0].status,'expired');assert.equal(expired.baseline.active_count,1);
 const rule=await run({...input,entries:[{...entry,pack_digest:'0'.repeat(64)}]});assert.equal(rule.baseline.decisions[0].status,'changed_rule');
 await writeFile(path,Buffer.concat([Buffer.from('\n'),source]));const changed=await run();assert.equal(changed.report.findings[0].id,f.id);assert.equal(changed.baseline.decisions[0].status,'changed_code');assert.equal(changed.baseline.active_count,1);
 await writeFile(path,source);const wrongKey=await run({...input,key:'cd'.repeat(32)});assert.equal(wrongKey.baseline.decisions[0].status,'changed_code');
 await writeFile(join(root,'src','invalid.py'),await fixture('invalid.py'));const partial=await run(input,3);assert.equal(partial.baseline.decisions[0].status,'incomplete');assert.equal(partial.baseline.suppressed_count,0);await rm(join(root,'src','invalid.py'));
 for(const entries of [[{...entry,rationale:' '}],[entry,entry],[{...entry,expires_at:snapshot.baseline.evaluated_at+367*86400}]])assert.equal(call(args,Buffer.from(JSON.stringify({...input,entries}))).status,2);
 assert.equal(call(args,Buffer.from(JSON.stringify({...input,key:'00'.repeat(32)}))).status,2);assert.equal(call(args,Buffer.from('{')).status,2);
 assert.equal(call([...args,'--format','sarif'],Buffer.from(JSON.stringify(input))).status,2);assert.equal(call([...args,'--cancel'],Buffer.from(JSON.stringify(input))).status,4);
 assert.deepEqual(await readFile(saved),old);
 const bad=structuredClone(accepted);bad.baseline.decisions[0].status='active';await assert.rejects(validateBaselineEvaluation(JSON.stringify(bad)));
 await writeFile(path,await fixture('safe.py'));const safe=await run();assert.deepEqual(safe.baseline.unused_entry_ids,[f.id]);assert.equal(safe.report.findings.length,0);
 await writeFile(join(root,'src','tests','suppressed.py'),await fixture('suppressed.py'));const sourceOnly=await run();assert.equal(sourceOnly.report.findings[0].disposition,'suppressed_test');assert.equal(sourceOnly.baseline.active_count,1);
 const marker=join(root,'executed');await writeFile(join(root,'src','marker.py'),'open('+JSON.stringify(marker)+', "w").write("unsafe")\n');call(args,Buffer.from(JSON.stringify(input)));await assert.rejects(access(marker));
 }finally{await rm(root,{recursive:true,force:true})}
});
