// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtemp,mkdir,readFile,writeFile,rm,symlink,access} from 'node:fs/promises';
import {tmpdir} from 'node:os';import {join,resolve} from 'node:path';import {createHash} from 'node:crypto';
const fixtures='tests/fixtures/cipherlint/C23/';
const sha=b=>createHash('sha256').update(b).digest('hex');
test('C23 actual pinned binary policy exits, official SARIF and restart recovery without token',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'c23-pinned-'));try{
 const root=join(dir,'target'),out=join(dir,'results');await mkdir(join(root,'src'),{recursive:true});await mkdir(out);
 const binary=resolve(process.env.C23_BINARY??'target/debug/cipherlint'),pin=process.env.C23_SHA256??sha(await readFile(binary));
 assert.equal(sha(await readFile(binary)),pin);
 const expected=JSON.parse(await readFile(fixtures+'expected.json','utf8'));
 const schema=resolve(process.env.C19_SARIF_SCHEMA??'dist/c19-external-schema/sarif-schema-2.1.0.json');
 const cfg=JSON.parse(await readFile(process.env.C23_CONFIG??fixtures+'config.json','utf8'));
 if(!process.env.C23_CONFIG){
  const d=spawnSync(binary,['findings-digest'],{env:{PATH:'/usr/bin:/bin'},timeout:10000});assert.equal(d.status,0);cfg.rule_pack_digest=d.stdout.toString().trim();
 }
 const config=join(dir,'config.json');await writeFile(config,JSON.stringify(cfg));
 const args=['-I','-B',resolve('scripts/pinned-ci.py'),'--binary',binary,'--sha256',pin,'--version',expected.version,'--source-commit',expected.source_commit,'--config',config,'--root',root,'--schema',schema];
 const file=join(root,'src','a.py');
 function call(name,changes={}){
  const a=[...args,'--output',join(out,name)];
  for(const [k,v] of Object.entries(changes)){a[a.indexOf('--'+k)+1]=v;}
  const p=spawnSync('/usr/bin/python3',a,{env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},timeout:160000,maxBuffer:1048576});assert.ifError(p.error);return p;
 }
 await writeFile(file,await readFile(fixtures+'unsafe.py'));
 const first=call('first.sarif');assert.equal(first.status,1,first.stderr.toString());const receipt=JSON.parse(first.stdout),accepted=await readFile(join(out,'first.sarif'));assert.equal(receipt.status,'policy_violation');assert.equal(receipt.report_sha256,sha(accepted));assert.equal(receipt.binary_sha256,pin);assert.equal(receipt.findings,1);
 assert.equal(JSON.parse(accepted).runs[0].results[0].ruleId,'tls-verification-disabled');
 const repeat=call('repeat.sarif');assert.equal(repeat.status,1);assert.deepEqual(await readFile(join(out,'repeat.sarif')),accepted);
 assert.equal(call('first.sarif').status,2);assert.deepEqual(await readFile(join(out,'first.sarif')),accepted);
 const fake=join(dir,'wrong-engine');await writeFile(fake,'#!/bin/sh\nexit 0\n');
 const wrong=call('wrong.sarif',{'binary':fake});assert.equal(wrong.status,2);assert.match(wrong.stderr.toString(),/binary_digest_mismatch/);await assert.rejects(access(join(out,'wrong.sarif')));
 const badVersion=call('version.sarif',{version:'99.0.0'});assert.equal(badVersion.status,2);assert.match(badVersion.stderr.toString(),/binary_version_mismatch/);
 const badSchema=call('schema.sarif',{schema:join(dir,'missing-schema')});assert.equal(badSchema.status,3);assert.match(badSchema.stderr.toString(),/sarif_validation_failed/);await assert.rejects(access(join(out,'schema.sarif')));
 const missing=call('missing.sarif',{binary:join(dir,'missing')});assert.equal(missing.status,3);
 await writeFile(config,'{');assert.equal(call('malformed.sarif').status,2);await writeFile(config,JSON.stringify({...cfg,rule_pack_digest:'0'.repeat(64)}));assert.equal(call('pack.sarif').status,2);await writeFile(config,JSON.stringify(cfg));
 const link=join(root,'src','link.py');await symlink(file,link);assert.equal(call('symlink.sarif').status,3);await rm(link);
 await writeFile(join(root,'src','bad.py'),await readFile(fixtures+'invalid.py'));const partial=call('partial.sarif');assert.equal(partial.status,3);assert.equal(JSON.parse(await readFile(join(out,'partial.sarif'))).runs[0].invocations[0].executionSuccessful,false);await rm(join(root,'src','bad.py'));
 await writeFile(file,await readFile(fixtures+'safe.py'));const clean=call('safe.sarif');assert.equal(clean.status,0);assert.equal(JSON.parse(clean.stdout).status,'candidate_pass');
 const marker=join(dir,'executed');await writeFile(file,'open('+JSON.stringify(marker)+', "w").write("unsafe")\n');call('marker.sarif');await assert.rejects(access(marker));
 await writeFile(config,JSON.stringify({...cfg,limits:{...cfg.limits,deadline_ms:1}}));assert.equal(call('deadline.sarif').status,4);await assert.rejects(access(join(out,'deadline.sarif')));
 assert.deepEqual(await readFile(join(out,'first.sarif')),accepted);
 console.log('C23_PINNED_BINARY_CI_PASS sha256='+pin+' exits=0,1,2,3,4 no-token validated-sarif restart-preserved');
 }finally{await rm(dir,{recursive:true,force:true})}
});
