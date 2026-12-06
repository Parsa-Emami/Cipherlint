// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {invokeWithInput} from './process-input.mjs';
import {once} from 'node:events';
import {mkdtemp,mkdir,readFile,writeFile,rm,symlink,access} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {binary} from '../../scripts/engine-runtime.mjs';
import {validateDomainContract} from '../../apps/web/src/lib/domain-contract.mjs';
const fixture=async name=>readFile(new URL('../fixtures/cipherlint/C08/'+name,import.meta.url));
const config=await fixture('config.json');const expected=JSON.parse(await fixture('expected.json'));
function run(args,input){const p=invokeWithInput(binary,args,input,5000);assert.ifError(p.error);return {p,v:JSON.parse(p.stdout)};}
async function tree(root){await mkdir(join(root,'src'));await writeFile(join(root,'src/z.py'),await fixture('z.py'));await writeFile(join(root,'src/a.php'),await fixture('a.php'));}
test('C08 actual discovery inventory deterministic and browser-compatible',async()=>{
 const root=await mkdtemp(join(tmpdir(),'c08-cli-'));try{await tree(root);const args=['discover','--config','-','--root',root];const a=run(args,config),b=run(args,config);assert.equal(a.p.status,0,a.p.stderr.toString());assert.equal(a.p.stderr.length,0);assert.deepEqual(a.p.stdout,b.p.stdout);assert.deepEqual(a.v.files,expected.files);assert.equal(a.v.total_bytes,expected.total_bytes);assert.equal(a.v.scan_performed,false);assert.equal(validateDomainContract('inventory',a.p.stdout.toString()).status,'valid');assert.throws(()=>validateDomainContract('inventory',JSON.stringify({...a.v,files:[...a.v.files].reverse()})),e=>e.code==='invalid_contract');}finally{await rm(root,{recursive:true,force:true})}
});
test('C08 invalid and interrupted discovery preserves authoritative report and never executes source',async()=>{
 const root=await mkdtemp(join(tmpdir(),'c08-recovery-'));try{await tree(root);const marker=join(root,'executed');await writeFile(join(root,'src/z.py'),'from pathlib import Path\nPath('+JSON.stringify(marker)+').write_text("unsafe")\n');const store=join(root,'store');const report=await readFile(new URL('../fixtures/cipherlint/C05/report.json',import.meta.url));const put=run(['storage','put',store,'op','report'],report);assert.equal(put.p.status,0);const manifest=await readFile(join(store,'manifest.json'));const args=['discover','--config','-','--root',root];for(const [wire,code] of [[Buffer.from('{'),2],[Buffer.from('{"schema_version":"2"}'),2],[Buffer.alloc(1048577,32),2],[Buffer.from(JSON.stringify({...JSON.parse(config),targets:['../outside']})),2]]){const r=run(args,wire);assert.equal(r.p.status,code);assert.equal(r.v.kind,'cli-error');assert.equal(r.v.scan_performed,false);}
 await symlink(marker,join(root,'src/link.py'));const bad=run(args,config);assert.equal(bad.p.status,3);assert.equal(bad.v.code,'unsafe_source_path');assert.equal(validateDomainContract('cli-error',bad.p.stdout.toString()).status,'valid');await rm(join(root,'src/link.py'));
 const cancelled=run([...args,'--cancel'],config);assert.equal(cancelled.p.status,4);assert.equal(cancelled.v.code,'cancelled');
 const child=spawn(binary,args,{stdio:['pipe','pipe','pipe']});child.stdin.on('error',()=>{});child.stdin.write('{');let out='';child.stdout.on('data',x=>out+=x);const closed=once(child,'close');child.kill('SIGKILL');const [,signal]=await closed;assert.equal(signal,'SIGKILL');assert.equal(out,'');child.stdin.destroy();
 const a=run(args,config);assert.equal(a.p.status,0,a.p.stderr.toString());assert.equal(a.v.scan_performed,false);assert.deepEqual(await readFile(join(store,'manifest.json')),manifest);assert.deepEqual(spawnSync(binary,['storage','get',store,'report']).stdout,report);await assert.rejects(access(marker));
 }finally{await rm(root,{recursive:true,force:true})}
});
