// SPDX-License-Identifier: Apache-2.0
// C40 is deliberately separate from historical C39 acceptance.
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { validReview } from './roadmap.mjs';
import { verifyRelease } from './verify-release.mjs';
const sha=/^[a-f0-9]{40}$/; const digest=/^[a-f0-9]{64}$/;
export const workflows={
  'contracts':'contracts.yml','plan-consistency':'plan.yml','c02-resources':'resources.yml',
  'pinned-binary-ci':'pinned-binary-ci.yml','runtime-engine':'runtime.yml',
  'web-foundation':'web.yml','native-package':'native-package.yml','full-package':'full-package.yml',
  'independent-onboarding':'c36-independent.yml','release-gate':'release-gate.yml'
};
const need=(ok,code)=>{if(!ok)throw Error(code);};
const git=(...args)=>execFileSync('git',args,{encoding:'utf8',timeout:30000}).trim();
export function runEvidence(payload,repo,commit,required) {
  need(sha.test(commit)&&Array.isArray(required)&&required.length===Object.keys(workflows).length&&required.every(x=>Object.hasOwn(workflows,x))&&new Set(required).size===required.length,'invalid_workflow_policy');
  need(payload&&Array.isArray(payload.workflow_runs)&&payload.total_count===payload.workflow_runs.length,'incomplete_run_listing');
  const accepted={}, attempts={};
  const ids=new Set();
  // A head-filtered Actions listing must have one current entry per run.
  for (const run of payload.workflow_runs) {
    need(Number.isSafeInteger(run?.id) && run.id>0 && !ids.has(run.id),'ambiguous_run_identity');
    ids.add(run.id);
  }
  for(const name of required){
    const matches=payload.workflow_runs.filter(r=>r.name===name&&r.path==='.github/workflows/'+workflows[name]&&r.head_sha===commit&&r.head_branch==='main'&&r.event==='push'&&r.head_repository?.full_name===repo&&r.repository?.full_name===repo);
    need(matches.length>0,'missing_exact_workflow:'+name);
    matches.sort((a,b)=>b.id-a.id||b.run_attempt-a.run_attempt);
    const run=matches[0];need(Number.isSafeInteger(run.id)&&run.id>0&&run.status==='completed'&&run.conclusion==='success','unsuccessful_latest_workflow:'+name);
    need(Number.isSafeInteger(run.run_attempt)&&run.run_attempt>0,'invalid_run_attempt:'+name);
    accepted[name]=run.id;
    attempts[name]=run.run_attempt;
  }
  return {accepted,attempts};
}
export function exactRuns(...args) {
  return runEvidence(...args).accepted;
}
export function reviewCheck(review,identity,commit,tree){
  need(sha.test(commit)&&sha.test(tree)&&/^sha256:[a-f0-9]{64}$/.test(identity),'invalid_candidate_identity');
  need(review?.project==='CipherLint'&&review.tested_commit===commit&&review.tested_tree===tree&&validReview(review,{id:'C40',source_identity:identity}),'missing_or_invalid_c40_review');
}
export function assertBinding(verified,commit,tree,expected){
  need(digest.test(expected)&&verified.status==='signature_verified'&&verified.source_commit===commit&&verified.source_tree===tree&&verified.archive_sha256===expected&&verified.revision===1,'signed_candidate_mismatch');
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  try {
    const [mode,commit,expected,runsPath,assetDir,fingerprint]=process.argv.slice(2);
    need(['runs','bundle'].includes(mode)&&sha.test(commit)&&digest.test(expected),'invalid_arguments');
    need(git('rev-parse','--is-shallow-repository')==='false','full_git_history_required');
    git('merge-base','--is-ancestor',commit,'HEAD');
    // Only public review, signature and session-continuation metadata may follow
    // the frozen release source. Runtime, packaging or workflow changes require
    // a new exact-source candidate and review.
    const changes=git('diff','--name-only',commit,'HEAD').split('\n').filter(Boolean);
    need(changes.every(p=>['docs/reviews/C40.json','docs/agents/SESSION_HANDOFF.json','docs/release/c40-signature/evidence.json','docs/release/c40-signature/signature.b64','docs/release/c40-signature/public.pem'].includes(p)),'candidate_changed_after_review');
    const tree=git('rev-parse',commit+'^{tree}');
    const identity=execFileSync('python3',['-B','-c','import sys; from pathlib import Path; sys.path.insert(0,"scripts"); from verify_ci_source import tree_files,source_identity; print(source_identity(tree_files(Path.cwd(),sys.argv[1])))',commit],{encoding:'utf8',timeout:60000}).trim();
    const required=JSON.parse(readFileSync('plans/release-gates.json','utf8')).c39_gate.required_workflows;
    const progress=JSON.parse(readFileSync('plans/progress.json','utf8'));
    need(progress.commits.find(p=>p.id==='C39')?.status==='verified','c39_not_verified');
    reviewCheck(JSON.parse(readFileSync('docs/reviews/C40.json','utf8')),identity,commit,tree);
    const {accepted,attempts}=runEvidence(JSON.parse(readFileSync(runsPath,'utf8')),process.env.GITHUB_REPOSITORY,commit,required);
    if(mode==='runs'){
      console.log(JSON.stringify({commit,tree,identity,accepted,attempts,full_package_run:accepted['full-package']}));
    }else{
      need(digest.test(fingerprint),'independently_pinned_signer_required');
      const archive=resolve(assetDir,'cipherlint-0.1.0-linux-x86_64-full.zip');
      const signed=verifyRelease({archive,evidence:resolve(assetDir,'evidence.json'),signature:resolve(assetDir,'signature'),trustedKey:resolve(assetDir,'public.pem'),trustedFingerprint:fingerprint,minimumRevision:0});
      assertBinding(signed,commit,tree,expected);
      const result=JSON.parse(execFileSync('sh',['scripts/package.sh','verify','--archive',archive,'--sha256',expected],{encoding:'utf8',timeout:60000}));
      need(result.source_commit===commit&&result.source_tree===tree,'package_source_mismatch');
      console.log(JSON.stringify({schema_version:1,project:'CipherLint',release_tag:'v1.0.0',engine_version:'0.1.0',candidate_commit:commit,candidate_tree:tree,source_identity:identity,archive_sha256:expected,signer_fingerprint:fingerprint,revision:signed.revision,review_commit:git('rev-parse','HEAD'),required_runs:accepted,required_attempts:attempts}));
    }
  }catch(e){console.error('C40 PREFLIGHT BLOCKED: '+e.message);process.exitCode=2;}
}
