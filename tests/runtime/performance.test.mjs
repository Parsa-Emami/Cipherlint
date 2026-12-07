// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';import {mkdtemp,writeFile,rm} from 'node:fs/promises';import {tmpdir} from 'node:os';import {join,resolve} from 'node:path';
import {validatePerformanceReport} from '../../apps/web/src/lib/performance-report.mjs';
test('C28 actual smoke measurements and explicit missing prerequisite or malformed scenario',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'c28-test-'));try{
 const args=['scripts/benchmark-local.mjs','--binary',resolve('target/debug/cipherlint'),'--work-dir',dir,'--profile','smoke'];
 const run=(a=args)=>{const p=spawnSync(process.execPath,a,{timeout:120000,maxBuffer:1048576});assert.ifError(p.error);return p};
 const p=run();assert.equal(p.status,0,p.stderr.toString());const v=validatePerformanceReport(p.stdout.toString());assert.equal(v.profile,'smoke');assert.equal(v.samples.length,31);assert.equal(v.hardware.cgroup_memory_peak_bytes,null);
 const bad=structuredClone(v);bad.samples.find(s=>s.label==='recovery').output_sha256='0'.repeat(64);assert.throws(()=>validatePerformanceReport(JSON.stringify(bad)),/invalid_contract/);
 const badPath=join(dir,'bad.json');await writeFile(badPath,'{');let x=run([...args,'--scenario',badPath]);assert.equal(x.status,2);assert.equal(x.stdout.length,0);assert.equal(JSON.parse(x.stderr).code,'invalid_scenario');
 x=run(args.map(a=>a===resolve('target/debug/cipherlint')?join(dir,'missing'):a));assert.equal(x.status,2);assert.equal(x.stdout.length,0);assert.equal(JSON.parse(x.stderr).code,'binary_unavailable');
 console.log('C28_SMOKE_BENCHMARK_PASS');
 }finally{await rm(dir,{recursive:true,force:true})}
});
