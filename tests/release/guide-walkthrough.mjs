// SPDX-License-Identifier: Apache-2.0
// Execute the exact trusted repository guide, not a duplicate command recipe.
import assert from 'node:assert/strict';
import {readFile,rm,realpath,lstat} from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
import {resolve,dirname,basename,join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHash} from 'node:crypto';
const expected=JSON.parse(await readFile('tests/fixtures/cipherlint/C34/expected.json','utf8'));
const guide=await readFile(expected.guide,'utf8');
const matches=[...guide.matchAll(/<!-- C34-WALKTHROUGH-BEGIN -->\n~~~sh\n([\s\S]+?)\n~~~\n<!-- C34-WALKTHROUGH-END -->/g)];
assert.equal(matches.length,1,'one exact documented walkthrough required');
const r=spawnSync('/bin/sh',['-eu','-c',matches[0][1]],{encoding:'utf8',timeout:90000,maxBuffer:1048576});
let work;
try {
 assert.ifError(r.error);assert.equal(r.status,0,(r.stdout??'')+(r.stderr??''));
 const marker=r.stdout.split('\n').find(l=>l.startsWith('C34_GUIDE_WORK='));
 assert.ok(marker);work=marker.slice('C34_GUIDE_WORK='.length);
 assert.equal(dirname(work),await realpath(tmpdir()));assert.match(basename(work),/^tmp\.[A-Za-z0-9]+$/);
 const st=await lstat(work);assert.ok(st.isDirectory()&&!st.isSymbolicLink()&&(st.mode&0o077)===0);
 const load=async name=>JSON.parse(await readFile(join(work,name),'utf8'));
 const report=await load('report.json'),detail=await load('findings.json'),sarif=await load('findings.sarif'),safe=await load('safe.json'),invalid=await load('invalid.json'),cancelled=await load('cancelled.json'),policy=await load('policy.json');
 assert.equal(report.status,'complete');assert.equal(report.findings.length,1);assert.equal(report.findings[0].rule_id,expected.rule_id);assert.equal(detail.findings[0].id.slice(4),report.findings[0].finding_id);assert.equal(sarif.runs[0].results[0].partialFingerprints['cipherlintFindingId/v1'],detail.findings[0].id);
 assert.equal(policy.exit_code,expected.unsafe_exit);assert.equal(safe.findings.length,0);assert.equal(safe.status,'complete');assert.equal(invalid.coverage.complete,false);assert.equal(cancelled.exit_code,expected.cancel_exit);
 const b=await readFile(join(work,'report.json'));assert.deepEqual(await readFile(join(work,'restored.json')),b);assert.deepEqual(await readFile(join(work,'recovered.json')),b);
 console.log('C34_GUIDE_WALKTHROUGH_PASS '+JSON.stringify({guide_sha256:createHash('sha256').update(guide).digest('hex'),report_sha256:createHash('sha256').update(b).digest('hex'),stable_id:detail.findings[0].id,unsafe_exit:1,safe_exit:0,invalid_exit:3,cancel_exit:4,restored:true,scope:'exact documented shell commands, actual engine'}));
}finally{if(work&&dirname(work)===await realpath(tmpdir())&&/^tmp\.[A-Za-z0-9]+$/.test(basename(work)))await rm(work,{recursive:true,force:true})}
