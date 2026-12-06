// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';import {once} from 'node:events';
import {mkdtemp,mkdir,readFile,writeFile,rm,symlink,access} from 'node:fs/promises';import {tmpdir} from 'node:os';import {join} from 'node:path';import {createHash} from 'node:crypto';
import {binary} from '../../scripts/engine-runtime.mjs';import {validateDomainContract} from '../../apps/web/src/lib/domain-contract.mjs';import {invokeWithInput} from './process-input.mjs';
const fixture=name=>readFile(new URL('../fixtures/cipherlint/C13/'+name,import.meta.url));
function call(args,input){const p=invokeWithInput(binary,args,input,10000);assert.ifError(p.error);return {p,v:JSON.parse(p.stdout)}}
const compile=['compile-rules','--pack','-'];
async function config(){const a=call(['compile-rules','--pack','builtin'],Buffer.alloc(0));assert.equal(a.p.status,0);const c=JSON.parse(await fixture('config.json'));c.rule_pack_digest=a.v.digest;return Buffer.from(JSON.stringify(c))}
test('C13 actual compiler rejects executable input and cycles; canonical digest independent of order',async()=>{
 const a=call(compile,await fixture('pack.json')),b=call(compile,await fixture('reordered.json'));assert.equal(a.p.status,0);assert.deepEqual(a.p.stdout,b.p.stdout);assert.equal(validateDomainContract('rule-pack',a.p.stdout.toString()).status,'valid');
 const canonical={schema_version:a.v.pack.schema_version,rules:a.v.pack.rules.map(r=>({id:r.id,role:r.role,origin:r.origin,summary:r.summary,requires:r.requires}))};
 assert.equal(a.v.digest,createHash('sha256').update(JSON.stringify(canonical)).digest('hex'));
 for(const n of ['cycle.json','executable.json']){const x=call(compile,await fixture(n));assert.equal(x.p.status,2);assert.equal(x.v.code,'invalid_contract')}
 for(const [bytes,code] of [[Buffer.from('{'),'invalid_contract'],[Buffer.alloc(65537,32),'size_limit']]){const x=call(compile,bytes);assert.equal(x.p.status,2);assert.equal(x.v.code,code)}
 const x=call([...compile,'--cancel'],await fixture('pack.json'));assert.equal(x.p.status,4);assert.equal(x.v.code,'cancelled');
});
test('C13 actual mixed-language evaluation, digest admission, restart and preserved store',async()=>{
 const root=await mkdtemp(join(tmpdir(),'c13-rules-'));try{await mkdir(join(root,'src'));for(const n of ['flow.php','flow.py'])await writeFile(join(root,'src',n),await fixture(n));
 const marker=join(root,'executed');await writeFile(join(root,'src/marker.py'),'open('+JSON.stringify(marker)+', "w").write("unsafe")\n');
 const store=join(root,'store');const report=await readFile(new URL('../fixtures/cipherlint/C05/report.json',import.meta.url));assert.equal(call(['storage','put',store,'op','report'],report).p.status,0);const manifest=await readFile(join(store,'manifest.json'));
 const args=['evaluate-rules','--config','-','--root',root],cfg=await config();const a=call(args,cfg);assert.equal(a.p.status,0,a.p.stderr.toString());assert.equal(a.v.matches.length,6);assert.equal(a.v.scan_performed,false);assert.ok(!a.p.stdout.includes('synthetic-secret'));assert.equal(validateDomainContract('rule-evaluation',a.p.stdout.toString()).status,'valid');assert.deepEqual(a.p.stdout,call(args,cfg).p.stdout);
 const bad=structuredClone(a.v);bad.matches.pop();assert.throws(()=>validateDomainContract('rule-evaluation',JSON.stringify(bad)),e=>e.code==='invalid_contract');
 assert.equal(call(args,await fixture('config.json')).v.code,'invalid_contract');const missing=call(['evaluate-rules','--config','-','--root',join(root,'missing')],cfg);assert.equal(missing.p.status,3);assert.equal(missing.v.code,'missing_prerequisite');
 await symlink(marker,join(root,'src/link.py'));assert.equal(call(args,cfg).v.code,'unsafe_source_path');await rm(join(root,'src/link.py'));
 const child=spawn(binary,args,{stdio:['pipe','pipe','pipe']});child.stdin.on('error',()=>{});child.stdin.write('{');let out='';child.stdout.on('data',x=>out+=x);const closed=once(child,'close');child.kill('SIGKILL');assert.equal((await closed)[1],'SIGKILL');assert.equal(out,'');child.stdin.destroy();
 assert.deepEqual(call(args,cfg).p.stdout,a.p.stdout);assert.deepEqual(await readFile(join(store,'manifest.json')),manifest);assert.deepEqual(spawnSync(binary,['storage','get',store,'report']).stdout,report);await assert.rejects(access(marker));
 await writeFile(join(root,'src/invalid.py'),'def broken(:\n');const partial=call(args,cfg);assert.equal(partial.p.status,3);assert.equal(partial.v.status,'incomplete');assert.equal(validateDomainContract('rule-evaluation',partial.p.stdout.toString()).status,'valid');
 }finally{await rm(root,{recursive:true,force:true})}
});
