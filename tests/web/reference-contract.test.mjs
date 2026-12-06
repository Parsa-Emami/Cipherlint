import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile, mkdtemp, mkdir, writeFile, symlink, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { verifyReference } from '../../scripts/verify-reference.mjs';
const read = async () => JSON.parse(await readFile(new URL('../scenarios/clone-to-value.json',import.meta.url),'utf8'));
test('C01 fixture and workflow specification validates without engine execution', async () => {
  const proof=await verifyReference(await read());
  assert.equal(proof.engine_executed,false);
  assert.equal(proof.steps,8);
  assert.equal(Object.keys(proof.fixture_sha256).length,5);
  assert.ok(Object.values(proof.fixture_sha256).every(h=>/^[a-f0-9]{64}$/.test(h)));
});
const cases=[
  ['missing step',s=>s.steps.pop(),/step/],
  ['missing action',s=>delete s.steps[0].action,/action/],
  ['missing expected output',s=>delete s.steps[0].expected,/expected/],
  ['missing failure',s=>delete s.steps[0].failure,/failure/],
  ['missing invariant',s=>s.expected_invariants.pop(),/invariant/],
  ['missing license',s=>delete s.fixtures[0].license,/license/],
  ['missing provenance',s=>delete s.fixtures[0].provenance,/provenance/],
  ['missing fixture reference',s=>s.steps[1].fixtures.pop(),/reference/],
  ['escaping fixture',s=>s.fixtures[0].path='../outside.py',/Unsafe/],
  ['absolute fixture',s=>s.fixtures[0].path='/tmp/outside.py',/Unsafe/],
  ['embedded traversal',s=>s.fixtures[0].path='tests/fixtures/cipherlint/C01/../outside.py',/Unsafe/],
  ['unsupported version',s=>s.schema_version=2,/version/],
  ['false engine claim',s=>s.engine_executed=true,/Engine execution/],
  ['false passed status',s=>s.status='passed',/Engine execution/],
  ['unsafe fixture declared clean',s=>s.fixtures[0].expect.findings=[],/expectation/],
  ['malformed syntax declared complete',s=>s.fixtures[4].expect.status='complete',/syntax/],
  ['missing output field',s=>s.output_contract.required_fields.pop(),/output/]
];
for (const [name,mutate,pattern] of cases) test('C01 rejects '+name,async()=>{
  const scenario=await read(); mutate(scenario); await assert.rejects(verifyReference(scenario),pattern);
});
test('C01 rejects an escaping symlink even with a syntactically valid fixture path',async()=>{
  const dir=await mkdtemp(join(tmpdir(),'cipherlint-c01-'));
  try {
    const scenario=await read();
    await mkdir(join(dir,'product'),{recursive:true});
    await writeFile(join(dir,'product/project.json'),await readFile(new URL('../../product/project.json',import.meta.url)));
    const fixture=join(dir,scenario.fixtures[0].path);
    await mkdir(join(dir,'tests/fixtures/cipherlint/C01'),{recursive:true});
    const outside=join(dir,'outside.py');
    await writeFile(outside,'# SPDX-License-Identifier: Apache-2.0\n');
    await symlink(outside,fixture);
    await assert.rejects(verifyReference(scenario,dir),/contained file/);
  } finally { await rm(dir,{recursive:true,force:true}); }
});
