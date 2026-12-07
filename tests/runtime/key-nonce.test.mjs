// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';import {once} from 'node:events';
import {mkdtemp,mkdir,readFile,writeFile,rm,symlink,access} from 'node:fs/promises';import {tmpdir} from 'node:os';import {join} from 'node:path';
import {binary} from '../../scripts/engine-runtime.mjs';import {validateDomainContract} from '../../apps/web/src/lib/domain-contract.mjs';import {invokeWithInput} from './process-input.mjs';
const fixture=name=>readFile(new URL('../fixtures/cipherlint/C15/'+name,import.meta.url));const expected=JSON.parse(await fixture('expected.json'));
function call(args,input){const p=invokeWithInput(binary,args,input,10000);assert.ifError(p.error);return {p,v:JSON.parse(p.stdout)}}
async function config(){const a=call(['compile-rules','--pack','key-nonce'],Buffer.alloc(0));assert.equal(a.p.status,0);assert.equal(validateDomainContract('rule-pack',a.p.stdout.toString()).status,'valid');const c=JSON.parse(await fixture('config.json'));c.rule_pack_digest=a.v.digest;return Buffer.from(JSON.stringify(c))}
test('C15 actual key nonce corpus, deterministic findings and redacted output',async()=>{
 const root=await mkdtemp(join(tmpdir(),'c15-key-'));try{await mkdir(join(root,'src'));const cfg=await config(),args=['check-key-nonce','--config','-','--root',root];
 for(const [name,count] of Object.entries(expected.findings)){await writeFile(join(root,'src',name),await fixture(name));const a=call(args,cfg);assert.equal(a.v.coverage?.finding_count,count,name+' '+a.p.stderr.toString());assert.equal(a.p.status,expected.incomplete.includes(name)?3:0,name);assert.equal(validateDomainContract('key-nonce',a.p.stdout.toString()).status,'valid');assert.equal(a.v.scan_performed,false);assert.ok(!a.p.stdout.includes('synthetic-secret')&&!a.p.stdout.includes('synthetic-fixed'));assert.deepEqual(a.p.stdout,call(args,cfg).p.stdout);await rm(join(root,'src',name));}
 for(const name of ['unsafe.php','unsafe.py','safe.php','safe.py'])await writeFile(join(root,'src',name),await fixture(name));const a=call(args,cfg);assert.equal(a.p.status,0);assert.equal(a.v.coverage.finding_count,7);const bad=structuredClone(a.v);bad.files.find(f=>f.path.endsWith('unsafe.php')).findings.pop();assert.throws(()=>validateDomainContract('key-nonce',JSON.stringify(bad)),e=>e.code==='invalid_contract');assert.equal(call(args,await fixture('config.json')).v.code,'invalid_contract');
 }finally{await rm(root,{recursive:true,force:true})}
});
test('C15 malformed traversal and interruption preserve accepted report; never execute source',async()=>{
 const root=await mkdtemp(join(tmpdir(),'c15-recovery-'));try{await mkdir(join(root,'src'));await writeFile(join(root,'src/unsafe.php'),await fixture('unsafe.php'));const cfg=await config(),args=['check-key-nonce','--config','-','--root',root];
 const marker=join(root,'executed');await writeFile(join(root,'src/marker.py'),'open('+JSON.stringify(marker)+', "w").write("unsafe")\n');
 const store=join(root,'store');const report=await readFile(new URL('../fixtures/cipherlint/C05/report.json',import.meta.url));assert.equal(call(['storage','put',store,'op','report'],report).p.status,0);const manifest=await readFile(join(store,'manifest.json'));
 for(const wire of [Buffer.from('{'),Buffer.from('{"schema_version":"2"}'),Buffer.alloc(1048577,32),Buffer.from(JSON.stringify({...JSON.parse(cfg),targets:['../outside']}))])assert.equal(call(args,wire).p.status,2);
 await symlink(marker,join(root,'src/link.py'));assert.equal(call(args,cfg).v.code,'unsafe_source_path');await rm(join(root,'src/link.py'));assert.equal(call([...args,'--cancel'],cfg).v.code,'cancelled');
 const child=spawn(binary,args,{stdio:['pipe','pipe','pipe']});child.stdin.on('error',()=>{});child.stdin.write('{');let out='';child.stdout.on('data',x=>out+=x);const closed=once(child,'close');child.kill('SIGKILL');assert.equal((await closed)[1],'SIGKILL');assert.equal(out,'');child.stdin.destroy();
 const a=call(args,cfg);assert.equal(a.p.status,0);assert.equal(a.v.coverage.finding_count,5);assert.deepEqual(await readFile(join(store,'manifest.json')),manifest);assert.deepEqual(spawnSync(binary,['storage','get',store,'report']).stdout,report);await assert.rejects(access(marker));
 }finally{await rm(root,{recursive:true,force:true})}
});
