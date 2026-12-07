import { readFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { resolve, isAbsolute } from 'node:path';
const root = fileURLToPath(new URL('../', import.meta.url));
const read = async path => JSON.parse(await readFile(resolve(root, path), 'utf8'));
const safe = path => typeof path === 'string' && path.length > 0 && !isAbsolute(path) && !path.split(/[\\/]/).includes('..');
export const REVIEW_GATES=["C05","C10","C15","C20","C25","C30","C35","C40"];
export const REVIEW_DIMENSIONS=["architecture-boundaries","domain-correctness","security-privacy","data-integrity-recovery","concurrency-resource-bounds","dependencies-licenses","tests-ci-regressions","documentation-release-claims"];
export function enhancedReview(review,state){
 if(!REVIEW_GATES.slice(3).includes(state.id))return true;
 const checks=review?.checks;
 return review?.coverage_from==='C01'&&review.coverage_through===state.id&&Array.isArray(checks)&&checks.length===REVIEW_DIMENSIONS.length&&new Set(checks.map(x=>x?.id)).size===REVIEW_DIMENSIONS.length&&checks.every(x=>x&&REVIEW_DIMENSIONS.includes(x.id)&&['passed','documented_limitation'].includes(x.status)&&typeof x.evidence==='string'&&x.evidence.trim().length>0);
}
export function validate(plan, progress, requirements, gates) {
  const errors = []; const seen = new Set(); const covered = new Set();
  const states = new Map(progress.commits.map(task => [task.id, task]));
  const ids = Array.from({ length: 40 }, (_, i) => 'C' + String(i + 1).padStart(2, '0'));
  if (JSON.stringify(plan.commits.map(t => t.id)) !== JSON.stringify(ids)) errors.push('Expected ordered C01-C40 tasks.');
  if (JSON.stringify(plan.commits.map(t => t.id)) !== JSON.stringify(progress.commits.map(t => t.id))) errors.push('Progress order mismatch.');
  for (const task of plan.commits) {
    for (const field of ['implementation_steps', 'acceptance', 'deliverables', 'negative_cases', 'read_before', 'verification_commands']) if (!Array.isArray(task[field]) || !task[field].length) errors.push(task.id + ': missing ' + field);
    if (!task.resources?.hardware || !task.resources?.fixture || !task.resources?.upstream?.length || !task.resources?.licenses) errors.push(task.id + ': incomplete resources');
    if (!task.before || !task.after || !task.rollback || !task.stop_conditions?.length) errors.push(task.id + ': incomplete execution boundary');
    if (!/^(feat|fix|docs|chore|test|ci|perf|build|refactor|style|revert)(\([a-z0-9-]+\))?: \S/.test(task.title)) errors.push(task.id + ': invalid commit title');
    if (task.depends_on.some(id => !seen.has(id))) errors.push(task.id + ': forward dependency');
    for (const path of [...task.deliverables, ...task.read_before, task.task_file, task.evidence_path, task.resources?.fixture?.path]) if (!safe(path)) errors.push(task.id + ': unsafe path');
    for (const command of task.verification_commands) if (!command.command || typeof command.available_now !== 'boolean' || !command.expected) errors.push(task.id + ': incomplete command');
    for (const command of task.verification_commands) {
      const introduced = command.introduced_by;
      if (!['web-foundation', 'oss-roadmap'].includes(introduced) && (!ids.includes(introduced) || ids.indexOf(introduced) > ids.indexOf(task.id))) errors.push(task.id + ': command requires a future task');
    }
    for (const id of task.requirements) covered.add(id);
    const state = states.get(task.id);
    if (!state || !['planned', 'in_progress', 'blocked', 'verified'].includes(state.status)) errors.push(task.id + ': invalid progress');
    if (state?.status === 'verified' && (!state.source_identity || !state.evidence?.length || task.depends_on.some(id => states.get(id)?.status !== 'verified'))) errors.push(task.id + ': unproved completion');
    seen.add(task.id);
  }
  const wanted = new Set(requirements.requirements.map(r => r.id));
  if (wanted.size !== requirements.requirements.length || [...wanted].some(id => !covered.has(id)) || [...covered].some(id => !wanted.has(id))) errors.push('Requirement coverage mismatch');
  for (const req of requirements.requirements) if (plan.commits.find(task => task.requirements.includes(req.id))?.id !== req.planned_commit) errors.push(req.id + ': wrong requirement owner');
  if (gates.usable_at !== 'C30' || gates.oss_v1_at !== 'C40' || typeof gates.core_ready !== 'boolean') errors.push('Missing explicit release gates');
  if (gates.core_ready && progress.commits.slice(0, 30).some(t => t.status !== 'verified')) errors.push('Core readiness requires C01-C30 proof');
  if(JSON.stringify(gates.mandatory_cumulative_reviews)!==JSON.stringify(REVIEW_GATES)||JSON.stringify(gates.cumulative_review_dimensions)!==JSON.stringify(REVIEW_DIMENSIONS))errors.push('Missing mandatory cumulative review gates');
  for(const id of REVIEW_GATES.slice(3)){const t=plan.commits.find(x=>x.id===id);if(!t?.deliverables.includes('docs/reviews/'+id+'.json')||!t?.read_before.includes('docs/agents/REVIEW_GATES.md'))errors.push(id+': missing cumulative review contract');}
  return errors;
}
export function validReview(review,state,proof=undefined) {
  const nonempty=x=>typeof x==='string'&&x.trim().length>0;
  return !!(review&&enhancedReview(review,state)&&(proof===undefined||(proof?.passed===true&&proof.commit_id===state.id&&proof.source_identity===state.source_identity&&proof.tested_commit===review.tested_commit&&proof.tested_tree===review.tested_tree))&&review.commit_id===state.id&&review.source_identity===state.source_identity&&review.passed===true&&/^[0-9a-f]{40}$/.test(review.tested_commit??'')&&/^[0-9a-f]{40}$/.test(review.tested_tree??'')&&nonempty(review.reviewer_type)&&Array.isArray(review.scope)&&review.scope.length&&review.scope.every(nonempty)&&Array.isArray(review.findings)&&review.findings.every(f=>f&&nonempty(f.id)&&nonempty(f.path)&&nonempty(f.issue)&&nonempty(f.remediation)&&['critical','high','medium','low'].includes(f.severity)&&(f.status==='resolved'||(['medium','low'].includes(f.severity)&&['documented limitation','deferred to actual scanner','deferred'].includes(f.status))))&&new Set(review.findings.map(f=>f.id)).size===review.findings.length&&Array.isArray(review.commands)&&review.commands.length&&review.commands.every(c=>c.exit_code===0&&nonempty(c.command)&&nonempty(c.output)));
}
export async function load() {
  const [plan, progress, requirements, gates, web] = await Promise.all(['plans/roadmap.json', 'plans/progress.json', 'plans/requirements.json', 'plans/release-gates.json', 'plans/web-roadmap.json'].map(read));
  const errors = validate(plan, progress, requirements, gates);
  for (const task of plan.commits) {
    for (const path of [...task.read_before, task.task_file]) try { await readFile(resolve(root, path)); } catch { errors.push(task.id + ': missing ' + path); }
    const state = progress.commits.find(t => t.id === task.id);
    if (state.status === 'verified') for (const path of state.evidence) {
      if (!safe(path)) { errors.push(task.id + ': unsafe evidence'); continue; }
      try { const proof = await read(path); if (!proof.passed || proof.planning_template || proof.commit_id !== task.id || proof.source_identity !== state.source_identity || !proof.commands?.length || proof.commands.some(c => c.exit_code !== 0)) errors.push(task.id + ': invalid evidence'); } catch { errors.push(task.id + ': missing evidence'); }
    }
  }
  for (const state of progress.commits) if (state.status === 'verified' && REVIEW_GATES.includes(state.id)) {
    try { const review = await read('docs/reviews/' + state.id + '.json');
      const path='docs/evidence/'+state.id+'.json';const proof=await read(path);
      if (!state.evidence.includes(path)||!validReview(review,state,proof)) errors.push(state.id + ': invalid mandatory review');
    } catch { errors.push(state.id + ': missing mandatory review'); }
  }
  if (web.tasks.length !== 8 || web.project !== plan.project) errors.push('Web task identity mismatch');
  for (const task of web.tasks) if (task.status === 'verified') for (const path of task.evidence ?? []) {
    if (!safe(path)) { errors.push('Unsafe web evidence'); continue; }
    try { const proof = await read(path); if (!proof.passed || !proof.web_tasks_verified?.includes(task.id)) errors.push(task.id + ': invalid historical web proof'); } catch { errors.push(task.id + ': missing web proof'); }
  }
  return { plan, progress, gates, errors };
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) try {
  const { plan, progress, gates, errors } = await load(); if (errors.length) { if(process.argv[2]==='release-check'){console.error('NOT RELEASE READY: '+errors.join('\n'));process.exitCode=2;}else throw new Error(errors.join('\n')); }
  const command = process.argv[2] ?? 'status';
  if (command === 'validate') console.log('Validated 40 detailed tasks, resources, references and progress; no runtime capability inferred.');
  else if (command === 'status') console.log(JSON.stringify({ project: plan.project, readiness: progress.readiness, verified: progress.commits.filter(t => t.status === 'verified').length, total: 40, core_ready: gates.core_ready, usable_at: 'C30', oss_v1_at: 'C40' }, null, 2));
  else if (command === 'show' || command === 'next') {
    const states = new Map(progress.commits.map(t => [t.id, t]));
    const task = command === 'show' ? plan.commits.find(t => t.id === process.argv[3]) : plan.commits.find(t => states.get(t.id).status !== 'verified' && t.depends_on.every(id => states.get(id).status === 'verified'));
    if (!task) throw new Error('No matching/dependency-ready task; inspect blockers.');
    console.log(JSON.stringify({ task, progress: states.get(task.id) }, null, 2));
  } else if (command === 'release-check') {
    const missing = progress.commits.slice(0, 38).filter(t => t.status !== 'verified').map(t => t.id);
    if (errors.length || missing.length || !gates.core_ready) { console.error('NOT RELEASE READY: actual C01-C38 and complete clone-to-value evidence required. Missing: ' + missing.join(', ')); process.exitCode = 2; }
    else {
      const args=['-B',resolve(root,'scripts/release_gate.py')];
      if(process.env.C39_FETCH_MISSING==='1')args.push('--fetch-missing');
      const result=spawnSync('python3',args,{cwd:root,stdio:'inherit',timeout:900000});
      if(result.error||result.signal||result.status!==0)process.exitCode=2;
    }
  } else throw new Error('Usage: npm run plan -- [validate|status|next|show C07|release-check]');
} catch (error) { console.error(error.message); process.exitCode = 1; }
