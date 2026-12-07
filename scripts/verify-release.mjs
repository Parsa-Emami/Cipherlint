// SPDX-License-Identifier: Apache-2.0
// C35 independent cryptographic preflight. Never installs or executes an archive.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { constants, openSync, closeSync, fstatSync, readSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
const CAP = 256 * 1024 * 1024;
const hex = /^[0-9a-f]{64}$/;
const git = /^[0-9a-f]{40}$/;
const target = 'x86_64-unknown-linux-gnu';
const fields = ['archive_bytes','archive_sha256','expires_at','issued_at','project','revision','schema_version','source_commit','source_tree','target'];
function need(ok, code) { if (!ok) throw new Error(code); }
function sha(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
function bounded(path, cap, digestOnly = false) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = fstatSync(fd, { bigint: true });
    need(before.isFile() && before.size > 0n && before.size <= BigInt(cap), 'invalid_file');
    const size = Number(before.size);
    const buf = Buffer.alloc(Math.min(size, 65536));
    const hash = createHash('sha256'), chunks = [];
    let count = 0;
    while (count < size) {
      const n = readSync(fd, buf, 0, Math.min(buf.length, size-count), null);
      need(n > 0, 'file_changed'); count += n;
      hash.update(buf.subarray(0,n));
      if (!digestOnly) chunks.push(Buffer.from(buf.subarray(0,n)));
    }
    need(readSync(fd, buf, 0, 1, null) === 0, 'file_changed');
    const after = fstatSync(fd, { bigint:true });
    need(before.size === after.size && before.mtimeNs === after.mtimeNs && before.ctimeNs === after.ctimeNs, 'file_changed');
    return digestOnly ? { bytes:count, sha256:hash.digest('hex') } : Buffer.concat(chunks);
  } finally { closeSync(fd); }
}
export function canonicalEvidence(v) {
  return Buffer.from(JSON.stringify(Object.fromEntries(fields.map(k=>[k,v[k]])))+'\n','utf8');
}
export function verifyRelease({archive,evidence,signature,trustedKey,trustedFingerprint,minimumRevision,now=Date.now()}) {
  need(typeof trustedFingerprint==='string' && hex.test(trustedFingerprint), 'trust_anchor_required');
  need(Number.isSafeInteger(minimumRevision) && minimumRevision>=0, 'revision_floor_required');
  need(Number.isSafeInteger(now) && now>=0, 'invalid_clock');
  const key = createPublicKey(bounded(trustedKey,16384));
  need(key.asymmetricKeyType==='ed25519', 'unsupported_signer');
  const fingerprint=sha(key.export({format:'der',type:'spki'}));
  need(fingerprint===trustedFingerprint, 'untrusted_signer');
  const raw=bounded(evidence,16384), sig=bounded(signature,64);
  need(sig.length===64 && verify(null,raw,key,sig), 'invalid_signature');
  let v;
  try { v=JSON.parse(raw.toString('utf8')); } catch { throw new Error('invalid_evidence'); }
  need(v && typeof v==='object' && !Array.isArray(v) && Object.keys(v).length===fields.length && canonicalEvidence(v).equals(raw), 'invalid_evidence');
  need(v.schema_version===1 && v.project==='CipherLint' && v.target===target &&
    typeof v.archive_sha256==='string' && hex.test(v.archive_sha256) &&
    typeof v.source_commit==='string' && git.test(v.source_commit) &&
    typeof v.source_tree==='string' && git.test(v.source_tree) &&
    Number.isSafeInteger(v.archive_bytes) && v.archive_bytes>0 && v.archive_bytes<=CAP &&
    Number.isSafeInteger(v.revision) && v.revision>0 &&
    Number.isSafeInteger(v.issued_at) && v.issued_at>=0 &&
    Number.isSafeInteger(v.expires_at) && v.expires_at>v.issued_at, 'invalid_evidence');
  need(v.issued_at<=now && now<v.expires_at,'expired_or_future_evidence');
  need(v.revision>minimumRevision,'stale_or_replayed_revision');
  const actual=bounded(archive,CAP,true);
  need(actual.bytes===v.archive_bytes && actual.sha256===v.archive_sha256,'archive_mismatch');
  return {status:'signature_verified',revision:v.revision,archive_sha256:actual.sha256,source_commit:v.source_commit,source_tree:v.source_tree,signer_fingerprint:fingerprint};
}
function main(args) {
  const names=['archive','evidence','signature','trusted-key','trusted-fingerprint','minimum-revision'];
  const values=new Map();
  for(let i=0;i<args.length;i+=2){
    const k=args[i]?.slice(2);
    need(args[i]?.startsWith('--') && names.includes(k) && !values.has(k) && args[i+1] && !args[i+1].startsWith('--'),'invalid_arguments');
    values.set(k,args[i+1]);
  }
  need(values.size===names.length && /^(0|[1-9][0-9]*)$/.test(values.get('minimum-revision')),'invalid_arguments');
  return verifyRelease({archive:values.get('archive'),evidence:values.get('evidence'),signature:values.get('signature'),trustedKey:values.get('trusted-key'),trustedFingerprint:values.get('trusted-fingerprint'),minimumRevision:Number(values.get('minimum-revision'))});
}
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href){
  try { console.log(JSON.stringify(main(process.argv.slice(2)))); }
  catch(e){ const known=new Set(['invalid_file','file_changed','trust_anchor_required','revision_floor_required','invalid_clock','unsupported_signer','untrusted_signer','invalid_signature','invalid_evidence','expired_or_future_evidence','stale_or_replayed_revision','archive_mismatch','invalid_arguments']); console.error(JSON.stringify({status:'error',code:known.has(e.message)?e.message:'invalid_input_or_io'}));process.exitCode=2; }
}
