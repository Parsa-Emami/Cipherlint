// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { runEvidence, exactRuns, reviewCheck, assertBinding, workflows } from '../../scripts/c40-gate.mjs';
import { REVIEW_DIMENSIONS } from '../../scripts/roadmap.mjs';
const repo='owner/project',commit='a'.repeat(40),tree='b'.repeat(40),hash='c'.repeat(64),identity='sha256:'+hash;
const required=Object.keys(workflows);
function runs(){const workflow_runs=required.map((name,i)=>({name,id:i+1,path:'.github/workflows/'+workflows[name],run_attempt:1,head_sha:commit,head_branch:'main',event:'push',head_repository:{full_name:repo},repository:{full_name:repo},status:'completed',conclusion:'success'}));return {total_count:workflow_runs.length,workflow_runs};}
function review(){return {project:'CipherLint',commit_id:'C40',passed:true,source_identity:identity,tested_commit:commit,tested_tree:tree,coverage_from:'C01',coverage_through:'C40',reviewer_type:'synthetic fixture only',scope:['fixture'],findings:[],checks:REVIEW_DIMENSIONS.map(id=>({id,status:'passed',evidence:'fixture'})),commands:[{command:'fixture',exit_code:0,output:'fixture'}]};}
test('C40 selects ten exact green push runs and rejects missing/incomplete/stale runs',()=>{
  assert.equal(Object.keys(exactRuns(runs(),repo,commit,required)).length,10);
  for(const change of [r=>r.workflow_runs[0].head_sha=tree,r=>r.workflow_runs[0].event='pull_request',r=>r.workflow_runs[0].head_repository.full_name='other/repo',r=>r.workflow_runs[0].path='.github/workflows/other.yml',r=>r.total_count++,r=>r.workflow_runs[0].conclusion='failure']){const r=runs();change(r);assert.throws(()=>exactRuns(r,repo,commit,required));}
  const newer=runs();newer.workflow_runs.push({...newer.workflow_runs[0],id:100,conclusion:'failure'});newer.total_count++;assert.throws(()=>exactRuns(newer,repo,commit,required));
});
test('C40 requires exact cumulative review and resolved critical/high findings',()=>{
  reviewCheck(review(),identity,commit,tree);
  for(const change of [r=>r.tested_tree=commit,r=>r.checks.pop(),r=>r.passed=false,r=>r.findings.push({id:'F1',severity:'high',path:'fixture',issue:'fixture',remediation:'fixture',status:'deferred'})]){const r=review();change(r);assert.throws(()=>reviewCheck(r,identity,commit,tree));}
});
test('C40 signed first release cannot change bytes, source, tree or revision',()=>{
  const r={status:'signature_verified',source_commit:commit,source_tree:tree,archive_sha256:hash,revision:1};assertBinding(r,commit,tree,hash);
  for(const change of [r=>r.revision=2,r=>r.source_commit=tree,r=>r.source_tree=commit,r=>r.archive_sha256='d'.repeat(64),r=>r.status='failed']){const v={...r};change(v);assert.throws(()=>assertBinding(v,commit,tree,hash));}
});

test('C40 freezes each attempt even when the rerun has the same ID and succeeds',()=>{
  const original=runs();
  const before=runEvidence(original,repo,commit,required);
  const updated=structuredClone(original);
  updated.workflow_runs.find(r=>r.name==='full-package').run_attempt++;
  const after=runEvidence(updated,repo,commit,required);
  assert.deepEqual(before.accepted,after.accepted);
  assert.equal(before.attempts['full-package'],1);
  assert.equal(after.attempts['full-package'],2);
  assert.notDeepEqual(before,after);
  updated.workflow_runs.reverse();
  assert.deepEqual(after,runEvidence(updated,repo,commit,required));
});
test('C40 refuses incomplete attempt evidence and conflicting run identities',()=>{
  for(const attempt of [null,undefined,0,-1,1.25,'1',Number.MAX_SAFE_INTEGER+1]){
    const r=runs(); r.workflow_runs[0].run_attempt=attempt;
    assert.throws(()=>runEvidence(r,repo,commit,required),/invalid_run_attempt/);
  }
  const r=runs();
  r.workflow_runs.push({...r.workflow_runs[0],run_attempt:2,conclusion:'failure'});
  r.total_count++;
  assert.throws(()=>runEvidence(r,repo,commit,required),/ambiguous_run_identity/);
});
