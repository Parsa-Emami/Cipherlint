// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';import {mkdtemp,readFile,writeFile,rm} from 'node:fs/promises';import {tmpdir} from 'node:os';import {join,resolve} from 'node:path';
import {validateQualityReport} from '../../apps/web/src/lib/quality-report.mjs';
test('C24 actual labeled corpus metrics, held-out split, reorder and bounded errors',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'c24-quality-'));try{
 const manifest=JSON.parse(await readFile('benchmarks/corpus-manifest.json','utf8')),path=join(dir,'manifest.json');
 const args=['-I','-B','benchmarks/evaluate.py','--binary',resolve('target/debug/cipherlint')];
 const run=(extra=[])=>{const p=spawnSync('/usr/bin/python3',[...args,...extra],{timeout:140000,maxBuffer:1048576});assert.ifError(p.error);return p};
 const first=run();assert.equal(first.status,0,first.stderr.toString());const report=validateQualityReport(first.stdout.toString());assert.equal(report.cases.length,56);assert.equal(report.groups.length,48);
 const aggregate=report.groups.filter(g=>g.language==='all'&&g.rule==='all');assert.equal(aggregate.length,2);for(const g of aggregate){assert.equal(g.samples,28);assert.equal(g.tp+g.fn,14);assert.equal(g.tp+g.fp+g.fn+g.tn,196)}
 // Independently verify known semantic contrast without forcing a perfect score.
 const caseById=id=>report.cases.find(c=>c.id===id);
 assert.ok(caseById('dev-tls-pos-python').observed.includes('tls-verification-disabled'));assert.ok(!caseById('dev-tls-neg-python').observed.includes('tls-verification-disabled'));
 await writeFile(path,JSON.stringify({...manifest,cases:[...manifest.cases].reverse()}));const reorder=run(['--manifest',path]);assert.equal(reorder.status,0,reorder.stderr.toString());assert.deepEqual(reorder.stdout,first.stdout);
 const invalid=structuredClone(report);invalid.groups[0].tp++;assert.throws(()=>validateQualityReport(JSON.stringify(invalid)),/invalid_contract/);
 const tooMany={...manifest,cases:Array(129).fill(manifest.cases[0])};await writeFile(path,JSON.stringify(tooMany));let bad=run(['--manifest',path]);assert.equal(bad.status,2);assert.match(bad.stderr.toString(),/corpus_size_limit/);assert.equal(bad.stdout.length,0);
 await writeFile(path,'{"schema_version":"1","schema_version":"1"}');bad=run(['--manifest',path]);assert.equal(bad.status,2);assert.match(bad.stderr.toString(),/duplicate_member/);
 bad=run(['--deadline-ms','1']);assert.equal(bad.status,4);assert.equal(bad.stdout.length,0);bad=run(['--cancel']);assert.equal(bad.status,4);assert.equal(bad.stdout.length,0);
 bad=run(['--binary',join(dir,'missing')]);assert.equal(bad.status,3);assert.equal(bad.stdout.length,0);
 const marker=join(dir,'executed');const changed=structuredClone(manifest);const c=changed.cases.find(c=>c.id==='dev-tls-pos-python');c.source='import requests\nrequests.get(url, verify=True)\nopen('+JSON.stringify(marker)+', "w").write("unsafe")\n';
 const limit=changed.cases.find(c=>c.id==='dev-tls-pos-php');limit.source="<?php\n"+"curl_setopt($ch,CURLOPT_SSL_VERIFYPEER,false);\n".repeat(257);
 await writeFile(path,JSON.stringify(changed));const contrast=run(['--manifest',path]);assert.equal(contrast.status,0,contrast.stderr.toString());const next=validateQualityReport(contrast.stdout.toString());
 assert.notEqual(next.dataset_sha256,report.dataset_sha256);assert.ok(!next.cases.find(c=>c.id===c.id&&c.id==='dev-tls-pos-python').observed.includes('tls-verification-disabled'));assert.equal(next.cases.find(c=>c.id==='dev-tls-pos-php').status,'incomplete');
 await assert.rejects(readFile(marker));
 console.log('C24_QUALITY_MEASURED '+JSON.stringify({dataset_sha256:report.dataset_sha256,binary_sha256:report.binary_sha256,rule_pack_digest:report.rule_pack_digest,groups:report.groups,cases:report.cases.filter(c=>JSON.stringify(c.expected)!==JSON.stringify(c.observed)||c.status==='incomplete').map(c=>({id:c.id,expected:c.expected,observed:c.observed,status:c.status,unresolved:c.unresolved}))}));
 }finally{await rm(dir,{recursive:true,force:true})}
});
