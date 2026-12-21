// SPDX-License-Identifier: Apache-2.0
// Read-only first-release reconciliation. Only the protected workflow may write.
import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, openSync, readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export const tag = 'v1.0.0';
export const title = 'CipherLint v1.0.0 — Open-source local release';
const archive = 'cipherlint-0.1.0-linux-x86_64-full.zip';
export const names = Object.freeze([archive, 'SHA256SUMS.txt', 'evidence.json', 'signature',
  'public.pem', 'RELEASE_MANIFEST.json', 'CI-RUNS.json', 'ASSET-SHA256SUMS.txt']);
const check = (ok, reason) => { if (!ok) throw Error(reason); };
const sha = value => typeof value === 'string' && /^[0-9a-f]{40}$/.test(value);
const positive = n => Number.isSafeInteger(n) && n > 0;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const json = path => JSON.parse(readFileSync(path, 'utf8'));

export function notes({ candidate, run }) {
  return [
    'First release of the bounded local PHP/Python candidate scanner and offline viewer.',
    'Engine 0.1.0 supports Linux x86_64/glibc with Node 24.19.0. Includes the signed archive, source, SBOM and notices.',
    "Verify the detached signature against the maintainer's independently published fingerprint before installation. No hosted scanner or security guarantee.",
    'Exact source ' + candidate,
    'Publication run https://github.com/Parsa-Emami/Cipherlint/actions/runs/' + run
  ].join('\n\n');
}

// Check the exact producer order and bytes. Never interpret a checksum file as
// a list of paths to open. The signature and source checks remain in c40-gate.
export function inventory(directory, policy) {
  const entries = readdirSync(directory, { withFileTypes: true });
  check(entries.length === names.length && entries.every(e => e.isFile() && names.includes(e.name)), 'asset_set');
  const files = [];
  let sums = '';
  for (const name of names) {
    const fd = openSync(join(directory, name), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const before = fstatSync(fd);
      const limit = name === archive ? 256 * 1024 * 1024 : 16 * 1024 * 1024;
      check(before.isFile() && positive(before.size) && before.size <= limit, 'asset_size');
      const data = readFileSync(fd);
      const after = fstatSync(fd);
      check(before.size === data.length && after.size === before.size &&
        before.ctimeMs === after.ctimeMs && before.mtimeMs === after.mtimeMs, 'asset_changed');
      const hash = digest(data);
      if (name === archive) check(hash === policy.archiveSha, 'archive_digest');
      if (name === 'SHA256SUMS.txt' || name === 'ASSET-SHA256SUMS.txt') {
        check(data.equals(Buffer.from(sums)), 'checksum_bytes');
      }
      if (name === 'RELEASE_MANIFEST.json') {
        const m = JSON.parse(data);
        check(m.schema_version === 1 && m.project === 'CipherLint' && m.release_tag === tag &&
          m.candidate_commit === policy.candidate && m.review_commit === policy.head &&
          m.archive_sha256 === policy.archiveSha && m.signer_fingerprint === policy.fingerprint &&
          m.revision === 1, 'manifest_binding');
      }
      files.push({ name, size: data.length, digest: 'sha256:' + hash });
      sums += hash + '  ' + name + '\n';
    } finally { closeSync(fd); }
  }
  return files;
}

export function reconcile(policy, files, releases, refs, phase) {
  const { candidate, head, run, attempt } = policy;
  check(sha(candidate) && sha(head) && positive(run) && positive(attempt), 'run_identity');
  check(['start', 'draft', 'published'].includes(phase), 'invalid_phase');
  const lines = refs.trim().split('\n');
  const main = head + '\trefs/heads/main';
  const target = candidate + '\trefs/tags/' + tag;
  check(lines.includes(main) && (lines.length === 1 ||
    (lines.length === 2 && lines.includes(target))), 'remote_ref_drift');
  check(Array.isArray(releases) && releases.length <= 1, 'first_release_only');
  if (releases.length === 0) {
    check(phase === 'start' && lines.length === 1, 'missing_release_or_existing_tag');
    return { action: 'create' };
  }
  const r = releases[0];
  check(positive(r.id) && r.tag_name === tag && r.target_commitish === candidate &&
    r.prerelease === false && r.author?.login === 'github-actions[bot]' && r.name === title &&
    typeof r.body === 'string' && r.body.replaceAll('\r\n', '\n').replace(/\n$/, '') === notes(policy), 'foreign_release');
  check(phase !== 'start' || attempt > 1, 'unexpected_existing_release');
  check(Array.isArray(r.assets) && r.assets.length === names.length && files.length === names.length, 'remote_asset_set');
  const ids = new Set();
  const assets = files.map(file => {
    const a = r.assets.find(item => item.name === file.name);
    check(a && positive(a.id) && !ids.has(a.id) && a.state === 'uploaded' &&
      a.size === file.size && a.digest === file.digest, 'remote_asset_mismatch');
    ids.add(a.id);
    return { id: a.id, ...file };
  });
  if (r.draft === true) {
    check(phase !== 'published' && r.published_at === null, 'draft_not_published');
    return { action:'resume', id:r.id, assets };
  }
  check(phase !== 'draft' && r.draft === false && !!r.published_at && lines.includes(target), 'invalid_public_release');
  return { action:'verify-only', id:r.id, assets };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const e = process.env;
    check(e.GITHUB_REPOSITORY === 'Parsa-Emami/Cipherlint' && e.GITHUB_REF === 'refs/heads/main' &&
      e.GITHUB_EVENT_NAME === 'workflow_dispatch' && e.TAG === tag && e.ARCHIVE === archive &&
      e.CONFIRMATION === 'publish-v1.0.0', 'unsupported_dispatch');
    const policy = { candidate:e.CANDIDATE, head:e.GITHUB_SHA, run:Number(e.GITHUB_RUN_ID),
      attempt:Number(e.GITHUB_RUN_ATTEMPT), archiveSha:e.ARCHIVE_SHA, fingerprint:e.FINGERPRINT };
    check(sha(policy.candidate) && sha(policy.head) && positive(policy.run) && positive(policy.attempt) &&
      [policy.archiveSha,policy.fingerprint].every(x => typeof x === 'string' && /^[a-f0-9]{64}$/.test(x)), 'bad_inputs');
    const [phase, directory, releaseFile, refsFile] = process.argv.slice(2);
    if (phase === 'notes') process.stdout.write(notes(policy));
    else if (phase === 'title') process.stdout.write(title);
    else {
      const files = inventory(directory, policy);
      if (phase === 'inventory') console.log(JSON.stringify(files));
      else console.log(JSON.stringify(reconcile(policy, files, json(releaseFile), readFileSync(refsFile,'utf8'), phase)));
    }
  } catch (error) {
    console.error('C40 release reconciliation blocked', error.message);
    process.exitCode = 2;
  }
}
