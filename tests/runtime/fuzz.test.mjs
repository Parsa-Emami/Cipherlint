// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';import {once} from 'node:events';
import {mkdtemp,mkdir,readFile,writeFile,rm,symlink,access} from 'node:fs/promises';
import {tmpdir} from 'node:os';import {join} from 'node:path';
import {binary} from '../../scripts/engine-runtime.mjs';
import {validateDomainContract,validateFindingIdentities} from '../../apps/web/src/lib/domain-contract.mjs';
import {invokeWithInput} from './process-input.mjs';
const seed=0x25c12026;
function mutator(){let x=seed;return n=>{x^=x<<13;x^=x>>>17;x^=x<<5;return (x>>>0)%n;}}
function mutate(bytes,next,i){let b=Buffer.from(bytes);const at=next(b.length+1);switch(i%4){case 0:return b.subarray(0,at);case 1:return Buffer.concat([b.subarray(0,at),Buffer.from([next(256)]),b.subarray(at)]);case 2:if(at<b.length)b[at]^=1<<next(8);return b;default:return Buffer.concat([b.subarray(0,at),b.subarray(at+1)]);}}
const fixture=async(p,n)=>readFile('tests/fixtures/cipherlint/'+p+'/'+n);
const call=(args,wire)=>{const p=invokeWithInput(binary,args,wire,10000);assert.ifError(p.error);assert.equal(p.signal,null);return p};
test('C25 actual contract mutations, interrupted storage and source fuzz preserve accepted bytes',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'c25-fuzz-'));try{
  const report=await fixture('C05','report.json'),store=join(dir,'store');assert.equal(call(['storage','put',store,'op','report'],report).status,0);const accepted=await readFile(join(store,'manifest.json'));
  const random=mutator();
  for(let i=0;i<64;i++){
   const wire=mutate(report,random,i);let browser=false;try{const text=new TextDecoder('utf-8',{fatal:true}).decode(wire);browser=validateDomainContract('result',text).status==='valid'}catch{}
   const p=call(['validate','result'],wire);assert.ok([0,2].includes(p.status));assert.equal(p.status===0,browser,'contract parity case '+i);
   if(!browser){const put=call(['storage','put',store,'bad-'+i,'bad-'+i],wire);assert.equal(put.status,2);assert.deepEqual(await readFile(join(store,'manifest.json')),accepted);}
  }
  const invalid=[Buffer.from('{'),Buffer.alloc(1048577,32),Buffer.from(JSON.stringify({...JSON.parse(report),schema_version:'2'})),Buffer.from(JSON.stringify({...JSON.parse(report),findings:[{...JSON.parse(report).findings[0],path:'../escape.py'}]}))];
  for(const wire of invalid)assert.equal(call(['storage','put',store,'bad','other'],wire).status,2);
  const link=join(dir,'link');await symlink(store,link);assert.equal(call(['storage','put',link,'other','other'],report).status,2);
  const child=spawn(binary,['storage','put',store,'interrupted','other'],{stdio:['pipe','pipe','pipe']});child.stdin.on('error',()=>{});child.stdin.write('{');const closed=once(child,'close');child.kill('SIGKILL');assert.equal((await closed)[1],'SIGKILL');child.stdin.destroy();
  assert.equal(call(['storage','put',store,'op','report'],report).status,0);assert.deepEqual(await readFile(join(store,'manifest.json')),accepted);assert.deepEqual(call(['storage','get',store,'report'],Buffer.alloc(0)).stdout,report);
  const root=join(dir,'target');await mkdir(join(root,'src'),{recursive:true});const config=JSON.parse(await fixture('C18','config.json'));config.rule_pack_digest=call(['findings-digest'],Buffer.alloc(0)).stdout.toString().trim();const wire=Buffer.from(JSON.stringify(config));const args=['check-findings','--config','-','--root',root];
  const inputs=[['py',await fixture('C25','tls-alias.py')],['php',await fixture('C15','unsafe.php')]];
  for(let i=0;i<32;i++){const [ext,src]=inputs[i%2],file=join(root,'src','case.'+ext);await writeFile(file,mutate(src,random,i));const p=call(args,wire);assert.ok([0,3].includes(p.status),'source fuzz '+i+': '+p.stderr);const v=JSON.parse(p.stdout);assert.equal(v.kind,'stable-findings');assert.equal(v.exit_code,p.status);assert.equal((await validateFindingIdentities(p.stdout.toString())).status,'valid');await rm(file);}
  const file=join(root,'src','case.py');for(const [n,status,code,count] of [['tls-alias.py','evaluated',0,1],['tls-alias-shadow.py','incomplete',3,0],['tls-import-from.py','incomplete',3,0]]){await writeFile(file,await fixture('C25',n));const p=call(args,wire),v=JSON.parse(p.stdout);assert.equal(p.status,code);assert.equal(v.status,status);assert.equal(v.findings.length,count);assert.equal((await validateFindingIdentities(p.stdout.toString())).status,'valid');}
  const marker=join(dir,'executed');await writeFile(file,'open('+JSON.stringify(marker)+', "w").write("unsafe")\n');call(args,wire);await assert.rejects(access(marker));await rm(file);await symlink(marker,file);assert.equal(JSON.parse(call(args,wire).stdout).code,'unsafe_source_path');
  assert.equal(call([...args,'--cancel'],wire).status,4);assert.deepEqual(await readFile(join(store,'manifest.json')),accepted);
  console.log('C25_RUNTIME_FUZZ_PASS contract_cases=64 source_cases=32 storage_preserved no_source_execution');
 }finally{await rm(dir,{recursive:true,force:true})}
});
