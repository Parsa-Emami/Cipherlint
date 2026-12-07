// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFile} from 'node:fs/promises';
import {binary} from '../../scripts/engine-runtime.mjs';
import {validateDomainContract} from '../../apps/web/src/lib/domain-contract.mjs';
const fixture=async name=>readFile(new URL('../fixtures/cipherlint/C07/'+name+'.json',import.meta.url));
function run(args,wire){const p=spawnSync(binary,args,{input:wire,timeout:5000});assert.ifError(p.error);return {p,raw:p.stdout.toString('utf8'),value:JSON.parse(p.stdout)};}
test('C07 actual CLI policy envelopes match browser contract and exit codes',async()=>{
 for(const [name,code] of [['pass',0],['violation',1],['partial',3]]){
  const {p,raw,value}=run(['policy','--report','-'],await fixture(name));assert.equal(p.status,code);assert.equal(value.exit_code,code);assert.equal(validateDomainContract('policy',raw).status,'valid');
  assert.throws(()=>validateDomainContract('policy',JSON.stringify({...value,exit_code:code===0?1:0})),e=>e.code==='invalid_contract');
  assert.throws(()=>validateDomainContract('policy',JSON.stringify({...value,matched_findings:value.finding_count+1})),e=>e.code==='invalid_contract');
 }
});
test('C07 actual typed errors match browser validation and cannot claim success',async()=>{
 for(const [args,wire,exit] of [[['scan','--config','-','--root','.'],await fixture('config'),2],[['policy','--report','-'],Buffer.from('{'),2],[['policy','--report','-','--cancel'],Buffer.alloc(0),4]]){
  const {p,raw,value}=run(args,wire);assert.equal(p.status,exit);assert.equal(validateDomainContract('cli-error',raw).status,'valid');
  assert.throws(()=>validateDomainContract('cli-error',JSON.stringify({...value,exit_code:exit===2?3:2})),e=>e.code==='invalid_contract');
 }
});
