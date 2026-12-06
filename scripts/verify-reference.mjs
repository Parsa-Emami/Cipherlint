import { readFile, realpath, lstat } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { resolve, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const prefix = 'tests/fixtures/cipherlint/C01/';
const stepIds = ['install','scan','repeat','sarif','viewer','privacy','restart','restore'];
const fixtureIds = ['PY-UNSAFE-RNG','PY-SAFE-RNG','PHP-UNSAFE-RNG','PHP-SAFE-RNG','PY-INVALID-SYNTAX'];
const present = v => typeof v === 'string' && v.trim().length > 0;
const equal = (a,b) => JSON.stringify(a) === JSON.stringify(b);
const requireThat = (ok, message) => { if (!ok) throw new Error(message); };
const safePath = p => typeof p === 'string' && p.startsWith(prefix) && /^[A-Za-z0-9_-]+\.(py|php)$/.test(p.slice(prefix.length));

export async function verifyReference(scenario, repository = root) {
  const repo = await realpath(repository);
  const product = JSON.parse(await readFile(resolve(repo,'product/project.json'),'utf8'));
  requireThat(scenario?.schema_version === 1 && scenario.project === 'CipherLint', 'Unsupported scenario version or project');
  requireThat(scenario.engine_executed === false && scenario.status === 'planned acceptance contract; not executed domain proof', 'Engine execution cannot be claimed by C01');
  requireThat(equal(scenario.expected_invariants, product.domain.invariants), 'Missing or changed domain invariant');
  requireThat(equal(scenario.output_contract?.required_fields, Object.keys(product.domain.fields)), 'Missing required domain output');
  requireThat(scenario.output_contract?.primary === product.domain.primary && scenario.output_contract?.sarif_version === '2.1.0' && scenario.output_contract?.zero_findings_means_secure === false && equal(scenario.output_contract?.finding_fields,['stable_id','category','relative_path','symbol','explanation','remediation']), 'Invalid output contract');
  requireThat(Array.isArray(scenario.steps) && equal(scenario.steps.map(s=>s.id),stepIds), 'Missing or reordered workflow step');
  for (const s of scenario.steps) requireThat(present(s.action) && present(s.expected) && present(s.failure), 'Missing action, expected output or failure: '+s.id);
  requireThat(Array.isArray(scenario.fixtures) && equal(scenario.fixtures.map(f=>f.id),fixtureIds), 'Missing or duplicate fixture reference');
  requireThat(equal(scenario.steps[1].fixtures,fixtureIds), 'Scan step fixture references missing or reordered');
  requireThat(Array.isArray(scenario.negative_uat) && scenario.negative_uat.length === 3 && scenario.negative_uat.every(present), 'Missing negative UAT');
  requireThat(Array.isArray(scenario.clean_host_commands) && scenario.clean_host_commands.length === 4 && scenario.clean_host_commands.every(present) && equal(scenario.requires_at_C30,['real engine and required local providers','the entire workflow','restart and restore','no paid/cloud account or sibling clone']), 'Missing clean-host acceptance');
  const paths = new Set();
  const hashes = {};
  for (const f of scenario.fixtures) {
    requireThat(safePath(f.path) && !paths.has(f.path), 'Unsafe or duplicate fixture path: '+f.path);
    paths.add(f.path);
    requireThat(f.license === 'Apache-2.0' && f.provenance === 'repository-authored synthetic fixture' && f.owner === 'CipherLint repository', 'Missing fixture license/provenance/owner: '+f.id);
    const language = f.id.startsWith('PY-') ? 'python' : 'php';
    requireThat(f.language === language && f.path.endsWith(language === 'python' ? '.py' : '.php'), 'Fixture language mismatch');
    const expected = f.expect;
    requireThat(expected && Array.isArray(expected.findings), 'Missing expected findings: '+f.id);
    if (f.id.includes('INVALID')) requireThat(expected.status === 'partial' && expected.coverage_complete === false && expected.diagnostic === 'syntax-error' && expected.findings.length === 0, 'Invalid syntax must be explicit');
    else {
      requireThat(expected.status === 'complete' && expected.findings.length === (f.id.includes('UNSAFE') ? 1 : 0), 'Incorrect fixture expectation: '+f.id);
      for (const finding of expected.findings) requireThat(finding.category === 'weak-randomness-key-generation' && finding.symbol === 'key_bytes' && present(finding.explanation) && present(finding.remediation), 'Missing explained finding: '+f.id);
    }
    const path = resolve(repo,f.path);
    const actual = await realpath(path);
    requireThat(actual === path && actual.startsWith(repo+sep) && (await lstat(path)).isFile(), 'Fixture is not a regular contained file: '+f.path);
    const bytes = await readFile(path);
    requireThat(bytes.length > 0 && bytes.length <= 65536 && bytes.toString('utf8').includes('SPDX-License-Identifier: Apache-2.0'), 'Invalid fixture bytes/license: '+f.id);
    hashes[f.path] = createHash('sha256').update(bytes).digest('hex');
  }
  return { project: 'CipherLint', task:'C01', scope:'specification only', engine_executed:false, steps:stepIds.length, fixtures:fixtureIds.length, fixture_sha256:hashes };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const scenario = JSON.parse(await readFile(resolve(root,'tests/scenarios/clone-to-value.json'),'utf8'));
    console.log(JSON.stringify(await verifyReference(scenario),null,2));
  } catch (error) { console.error('REFERENCE CONTRACT FAILED: '+error.message); process.exitCode=1; }
}
