import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { setup, supportedNode } from '../../scripts/oss-bootstrap.mjs';
import { validate, validReview, REVIEW_GATES, REVIEW_DIMENSIONS } from '../../scripts/roadmap.mjs';
test('setup validates toolchain/options and stops at the first failed install', () => {
  assert.equal(supportedNode('v24.19.0'), true); assert.equal(supportedNode('v25.1.0'), false);
  assert.throws(() => setup(['--unknown']), /options/);
  const prior = process.env.npm_execpath; process.env.npm_execpath ??= 'test-npm';
  let calls = 0; assert.throws(() => setup([], () => { calls++; return { status: 1 }; }), /failed/); assert.equal(calls, 1);
  assert.equal(setup(['--check'], () => { throw new Error('must not execute'); }).executed, false);
  if (prior === undefined) delete process.env.npm_execpath; else process.env.npm_execpath = prior;
});
test('roadmap rejects absent resources, escaping paths and unproved completion', async () => {
  const read = async path => JSON.parse(await readFile(new URL('../../' + path, import.meta.url), 'utf8'));
  const values = await Promise.all(['plans/roadmap.json', 'plans/progress.json', 'plans/requirements.json', 'plans/release-gates.json'].map(read));
  assert.deepEqual(validate(...values), []);
  const missing = structuredClone(values); delete missing[0].commits[6].resources.fixture;
  assert.ok(validate(...missing).some(e => e.includes('resources')));
  const unsafe = structuredClone(values); unsafe[0].commits[6].deliverables.push('../escape'); assert.ok(validate(...unsafe).some(e => e.includes('unsafe')));
  const circular = structuredClone(values); circular[0].commits[0].verification_commands[1].introduced_by = 'C06'; assert.ok(validate(...circular).some(e => e.includes('future task')));
  const unsafeFixture = structuredClone(values); unsafeFixture[0].commits[6].resources.fixture.path = '../escape'; assert.ok(validate(...unsafeFixture).some(e => e.includes('unsafe')));
  const fake = structuredClone(values); const target = fake[1].commits[6]; target.status = 'verified'; target.evidence = []; target.source_identity = null; assert.ok(validate(...fake).some(e => e.includes('C07: unproved completion')));
});

test('mandatory review rejects malformed severity, unresolved findings, duplicate IDs and missing proof',async()=>{
 const review=JSON.parse(await readFile(new URL('../../docs/reviews/C05.json',import.meta.url),'utf8'));
 const state={id:'C05',source_identity:review.source_identity};
 assert.equal(validReview(review,state),true);
 for(const patch of [{severity:'HIGH'},{severity:'high',status:'deferred'},{status:'pending'}]){
  const bad=structuredClone(review);Object.assign(bad.findings[0],patch);assert.equal(validReview(bad,state),false);
 }
 assert.equal(validReview({...review,findings:[...review.findings,review.findings[0]]},state),false);
 assert.equal(validReview({...review,commands:[]},state),false);
 assert.equal(validReview({...review,tested_commit:'fake'},state),false);
});

test('mandatory review must bind the same tested commit and tree as phase evidence',async()=>{
 const review=JSON.parse(await readFile(new URL('../../docs/reviews/C05.json',import.meta.url),'utf8'));const proof=JSON.parse(await readFile(new URL('../../docs/evidence/C05.json',import.meta.url),'utf8'));
 const state={id:'C05',source_identity:review.source_identity};assert.equal(validReview(review,state,proof),true);
 assert.equal(validReview(review,state,{...proof,tested_tree:'0'.repeat(40)}),false);assert.equal(validReview(review,state,{...proof,tested_commit:'0'.repeat(40)}),false);assert.equal(validReview(review,state,{...proof,passed:false}),false);
});

test('future cumulative gates include C40 and reject missing dimensions or coverage',async()=>{
 const base=JSON.parse(await readFile(new URL('../../docs/reviews/C05.json',import.meta.url),'utf8'));
 for(const id of ['C20','C25','C30','C35','C40']){
  assert.ok(REVIEW_GATES.includes(id));
  const state={id,source_identity:base.source_identity},review={...base,commit_id:id,coverage_from:'C01',coverage_through:id,checks:REVIEW_DIMENSIONS.map(id=>({id,status:'passed',evidence:'synthetic validator fixture'}))};
  assert.equal(validReview(review,state),true);
  assert.equal(validReview({...review,checks:review.checks.slice(1)},state),false);
  assert.equal(validReview({...review,coverage_through:'C19'},state),false);
  assert.equal(validReview({...review,checks:review.checks.map((x,i)=>i===0?{...x,evidence:''}:x)},state),false);
 }
});
