// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';import {once} from 'node:events';
import {mkdtemp,mkdir,readFile,writeFile,rm,symlink,access} from 'node:fs/promises';
import {tmpdir} from 'node:os';import {join} from 'node:path';
import {binary} from '../../scripts/engine-runtime.mjs';
import {validateDomainContract} from '../../apps/web/src/lib/domain-contract.mjs';
import {invokeWithInput} from './process-input.mjs';
const fixture=n=>readFile(new URL('../fixtures/cipherlint/C21/'+n,import.meta.url));
const call=(args,input)=>{const p=invokeWithInput(binary,args,input,20000);assert.ifError(p.error);return {p,v:JSON.parse(p.stdout)}};
test('C21 actual generated AST and source budgets fail closed and recover without changing accepted bytes',async()=>{
 const root=await mkdtemp(join(tmpdir(),'c21-budget-'));try{
 const cfg=JSON.parse(await fixture('config.json')),expected=JSON.parse(await fixture('expected.json'));const args=['parse-python','--config','-','--root',root];
 const wire=Buffer.from(JSON.stringify(cfg));await mkdir(join(root,'src'));const file=join(root,'src','safe.py'),safe=await fixture('safe.py');await writeFile(file,safe);
 const store=join(root,'store'),report=await readFile(new URL('../fixtures/cipherlint/C05/report.json',import.meta.url));assert.equal(call(['storage','put',store,'op','report'],report).p.status,0);const manifest=await readFile(join(store,'manifest.json'));
 const initial=call(args,wire);assert.equal(initial.p.status,0);assert.equal(initial.v.status,'parsed');
 await writeFile(file,(await fixture('generated-line.py')).toString().repeat(expected.generated_repeats));
 const generated=call(args,wire);assert.equal(generated.p.status,3,generated.p.stderr.toString());assert.equal(generated.v.status,expected.generated_status);assert.equal(generated.v.files[0].status,expected.generated_file_status);assert.equal(generated.v.coverage.resource_limit,1);assert.equal(validateDomainContract('python-syntax',generated.p.stdout.toString()).status,'valid');
 const tooFast=structuredClone(cfg);tooFast.limits.deadline_ms=1;
 const timed=call(args,Buffer.from(JSON.stringify(tooFast)));assert.equal(timed.p.status,4);assert.equal(timed.v.code,expected.deadline_code);assert.equal(validateDomainContract('cli-error',timed.p.stdout.toString()).status,'valid');
 await writeFile(file,Buffer.alloc(cfg.limits.max_file_bytes+1,32));const huge=call(args,wire);assert.equal(huge.p.status,3);assert.equal(huge.v.code,expected.oversize_code);
 await writeFile(file,safe);
 for(const bad of [Buffer.from('{'),Buffer.from('{"schema_version":"2"}'),Buffer.alloc(1048577,32),Buffer.from(JSON.stringify({...cfg,targets:['../outside']}))]){
  const r=call(args,bad);assert.equal(r.p.status,2);assert.equal(r.v.kind,'cli-error');assert.equal(r.v.scan_performed,false);
 }
 const marker=join(root,'executed');await symlink(marker,join(root,'src','link.py'));assert.equal(call(args,wire).v.code,'unsafe_source_path');await rm(join(root,'src','link.py'));
 assert.equal(call([...args,'--cancel'],wire).v.code,'cancelled');
 const child=spawn(binary,args,{stdio:['pipe','pipe','pipe']});child.stdin.on('error',()=>{});child.stdin.write('{');let out='';child.stdout.on('data',x=>out+=x);const closed=once(child,'close');child.kill('SIGKILL');assert.equal((await closed)[1],'SIGKILL');assert.equal(out,'');child.stdin.destroy();
 await writeFile(file,'open('+JSON.stringify(marker)+', "w").write("unsafe")\n');call(args,wire);await assert.rejects(access(marker));await writeFile(file,safe);
 const final=call(args,wire);assert.equal(final.p.status,0);assert.deepEqual(final.p.stdout,initial.p.stdout);assert.deepEqual(await readFile(join(store,'manifest.json')),manifest);assert.deepEqual(spawnSync(binary,['storage','get',store,'report']).stdout,report);
 }finally{await rm(root,{recursive:true,force:true})}
});
