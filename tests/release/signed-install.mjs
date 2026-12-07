// SPDX-License-Identifier: Apache-2.0
// Real C31 package candidate, ephemeral test identity, isolated private root.
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {mkdtempSync,readFileSync,writeFileSync,rmSync,statSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {canonicalEvidence} from '../../scripts/verify-release.mjs';
const [archive,commit,tree,report]=process.argv.slice(2);
assert.ok(archive&&commit&&tree&&report);
const d=mkdtempSync(join(tmpdir(),'c35-real-'));
try{
 const {publicKey,privateKey}=generateKeyPairSync('ed25519');
 const digest=b=>createHash('sha256').update(b).digest('hex');
 const fp=digest(publicKey.export({format:'der',type:'spki'}));
 const key=join(d,'key'),evidence=join(d,'evidence'),signature=join(d,'sig'),root=join(d,'authority'),store=join(d,'reports');
 writeFileSync(key,publicKey.export({format:'pem',type:'spki'}));
 const bytes=readFileSync(archive),hash=digest(bytes),now=Date.now();
 function seal(revision,source=commit){
   const v=canonicalEvidence({archive_bytes:bytes.length,archive_sha256:hash,expires_at:now+600000,issued_at:now-1000,project:'CipherLint',revision,schema_version:1,source_commit:source,source_tree:tree,target:'x86_64-unknown-linux-gnu'});
   writeFileSync(evidence,v);writeFileSync(signature,sign(null,v,privateKey));
 }
 function call(cmd,args,input){return spawnSync(cmd,args,{encoding:'utf8',input,timeout:120000,maxBuffer:1048576});}
 function run(args,code=0){const x=call('/usr/bin/python3',['-I','-B','scripts/install-release.py',...args]);assert.equal(x.status,code,x.stderr);return JSON.parse(code?x.stderr:x.stdout);}
 const flags=['install','--root',root,'--archive',archive,'--evidence',evidence,'--signature',signature,'--key',key];
 const state=()=>run(['status','--root',root]);
 run(['init','--root',root,'--fingerprint',fp]);
 seal(1,'a'.repeat(40));assert.equal(run(flags,2).code,'source_identity_mismatch');assert.equal(state().floor,0);
 seal(1);const first=run(flags);assert.equal(state().floor,1);
 const exe=join(first.payload,'target/debug/cipherlint');
 const b=readFileSync(report,'utf8');let x=call(exe,['storage','put',store,'c35-op','c35-report'],b);assert.equal(x.status,0,x.stderr);
 seal(1);assert.equal(run(flags,2).code,'stale_or_replayed_revision');
 seal(2);const second=run(flags);assert.equal(state().floor,2);
 const newExe=join(second.payload,'target/debug/cipherlint');
 x=call(newExe,['storage','get',store,'c35-report']);assert.equal(x.status,0,x.stderr);assert.equal(x.stdout,b);
 assert.equal(call(exe,['storage','get',store,'c35-report']).stdout,b);
 seal(1);assert.equal(run(flags,2).code,'stale_or_replayed_revision');assert.equal(state().floor,2);
 assert.ok(statSync(exe).isFile());assert.equal(digest(readFileSync(archive)),hash);
 console.log('C35_SIGNED_INSTALL_CANDIDATE_PASS '+JSON.stringify({archive_sha256:hash,revision_floor:2,source_commit:commit,source_tree:tree,report_sha256:digest(b),same_binary_two_signed_revisions:true,production_key:false,rollback_certified:false}));
}finally{rmSync(d,{recursive:true,force:true});}
