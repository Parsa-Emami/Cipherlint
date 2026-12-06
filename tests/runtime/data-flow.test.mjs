// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';import {once} from 'node:events';
import {mkdtemp,mkdir,readFile,writeFile,rm,symlink,access} from 'node:fs/promises';import {tmpdir} from 'node:os';import {join} from 'node:path';
import {binary} from '../../scripts/engine-runtime.mjs';import {validateDomainContract} from '../../apps/web/src/lib/domain-contract.mjs';
import {invokeWithInput} from './process-input.mjs';
const fixture=name=>readFile(new URL('../fixtures/cipherlint/C12/'+name,import.meta.url));const config=await fixture('config.json');
const expected=JSON.parse(await fixture('expected.json'));
function call(args,input){const p=invokeWithInput(binary,args,input,10000);assert.ifError(p.error);return {p,v:JSON.parse(p.stdout)}}
async function tree(root){await mkdir(join(root,'src'));for(const name of ['flow.py','flow.php'])await writeFile(join(root,'src',name),await fixture(name))}
test('C12 real mixed-language flow propagates aliases and call summaries with redacted origins',async()=>{
 const root=await mkdtemp(join(tmpdir(),'c12-flow-'));try{await tree(root);const args=['data-flow','--config','-','--root',root];const a=call(args,config),b=call(args,config);assert.equal(a.p.status,0,a.p.stderr.toString());assert.deepEqual(a.p.stdout,b.p.stdout);assert.equal(a.v.coverage.fact_count,8);assert.equal(a.v.coverage.unknown_origins,0);assert.equal(a.v.coverage.parsed,2);
 for(const f of a.v.files){assert.equal(f.facts.length,expected.facts_per_file);for(const role of ['key','nonce','algorithm']){const item=f.facts.find(x=>x.fact.role===role);assert.equal(item.origin.kind,expected[role+'_origin']);assert.ok(item.origin.spans[0].end_byte<=item.fact.span.start_byte);}}
 assert.equal(a.v.scan_performed,false);assert.ok(!a.p.stdout.includes('synthetic-secret'));assert.equal(validateDomainContract('data-flow',a.p.stdout.toString()).status,'valid');
 const bad=structuredClone(a.v);bad.files[0].facts[0].origin.hops=17;assert.throws(()=>validateDomainContract('data-flow',JSON.stringify(bad)),e=>e.code==='invalid_contract');
 await writeFile(join(root,'src/invalid.py'),await fixture('invalid.py'));const partial=call(args,config);assert.equal(partial.p.status,3);assert.equal(partial.v.status,'incomplete');assert.equal(partial.v.files.at(-1).status,'syntax_error');assert.equal(partial.v.files.at(-1).facts.length,0);assert.equal(validateDomainContract('data-flow',partial.p.stdout.toString()).status,'valid');
 }finally{await rm(root,{recursive:true,force:true})}
});
test('C12 missing root, malformed input, symlink, cancellation and restart preserve accepted report',async()=>{
 const root=await mkdtemp(join(tmpdir(),'c12-recovery-'));try{await tree(root);const marker=join(root,'executed');await writeFile(join(root,'src/marker.py'),'open('+JSON.stringify(marker)+', "w").write("unsafe")\n');const store=join(root,'store');const report=await readFile(new URL('../fixtures/cipherlint/C05/report.json',import.meta.url));assert.equal(call(['storage','put',store,'op','report'],report).p.status,0);const manifest=await readFile(join(store,'manifest.json'));const args=['data-flow','--config','-','--root',root];
 const missing=call(['data-flow','--config','-','--root',join(root,'missing')],config);assert.equal(missing.p.status,3);assert.equal(missing.v.code,'missing_prerequisite');
 for(const wire of [Buffer.from('{'),Buffer.from('{"schema_version":"2"}'),Buffer.alloc(1048577,32),Buffer.from(JSON.stringify({...JSON.parse(config),targets:['../outside']}))]){const r=call(args,wire);assert.equal(r.p.status,2);assert.equal(r.v.kind,'cli-error')}
 await symlink(marker,join(root,'src/link.py'));const bad=call(args,config);assert.equal(bad.p.status,3);assert.equal(bad.v.code,'unsafe_source_path');await rm(join(root,'src/link.py'));const cancelled=call([...args,'--cancel'],config);assert.equal(cancelled.p.status,4);assert.equal(cancelled.v.code,'cancelled');
 const child=spawn(binary,args,{stdio:['pipe','pipe','pipe']});child.stdin.on('error',()=>{});child.stdin.write('{');let out='';child.stdout.on('data',x=>out+=x);const closed=once(child,'close');child.kill('SIGKILL');assert.equal((await closed)[1],'SIGKILL');assert.equal(out,'');child.stdin.destroy();
 const a=call(args,config);assert.equal(a.p.status,0,a.p.stderr.toString());assert.deepEqual(a.p.stdout,call(args,config).p.stdout);assert.deepEqual(await readFile(join(store,'manifest.json')),manifest);assert.deepEqual(spawnSync(binary,['storage','get',store,'report']).stdout,report);await assert.rejects(access(marker));
 }finally{await rm(root,{recursive:true,force:true})}
});
