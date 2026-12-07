// SPDX-License-Identifier: Apache-2.0
// Distinct source packages, real scanner/store, isolated test identity.
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {mkdtempSync,readFileSync,writeFileSync,rmSync,statSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {canonicalEvidence} from '../../scripts/verify-release.mjs';
const [archive,commit,tree,report,priorArchive,priorCommit,priorTree,disk]=process.argv.slice(2);
assert.ok(archive&&commit&&tree&&report&&priorArchive&&priorCommit&&priorTree&&disk);
assert.notEqual(commit,priorCommit);
const d=mkdtempSync(join(tmpdir(),'c35-real-'));
try{
 const {publicKey,privateKey}=generateKeyPairSync('ed25519');
 const digest=b=>createHash('sha256').update(b).digest('hex');
 const fp=digest(publicKey.export({format:'der',type:'spki'}));
 const key=join(d,'key'),evidence=join(d,'evidence'),signature=join(d,'sig'),root=join(d,'authority'),store=join(d,'reports');
 writeFileSync(key,publicKey.export({format:'pem',type:'spki'}));
 const hash=digest(readFileSync(archive)),priorHash=digest(readFileSync(priorArchive));
 assert.notEqual(hash,priorHash);
 function seal(revision,file=archive,source=commit,sourceTree=tree){
   const bytes=readFileSync(file),now=Date.now();
   const v=canonicalEvidence({archive_bytes:bytes.length,archive_sha256:digest(bytes),expires_at:now+600000,issued_at:now-1000,project:'CipherLint',revision,schema_version:1,source_commit:source,source_tree:sourceTree,target:'x86_64-unknown-linux-gnu'});
   writeFileSync(evidence,v);writeFileSync(signature,sign(null,v,privateKey));
 }
 function call(cmd,args,input){return spawnSync(cmd,args,{encoding:'utf8',input,timeout:120000,maxBuffer:1048576});}
 function run(args,code=0){const x=call('/usr/bin/python3',['-I','-B','scripts/install-release.py',...args]);assert.equal(x.status,code,x.stderr);return JSON.parse(code?x.stderr:x.stdout);}
 const flags=(file=archive,at=root,op='install')=>[op,'--root',at,'--archive',file,'--evidence',evidence,'--signature',signature,'--key',key];
 const state=()=>run(['status','--root',root]);
 run(['init','--root',root,'--fingerprint',fp]);
 seal(1,archive,'a'.repeat(40));assert.equal(run(flags(),2).code,'source_identity_mismatch');assert.equal(state().floor,0);
 seal(1,priorArchive,priorCommit,priorTree);const first=run(flags(priorArchive));assert.equal(state().floor,1);
 const exe=join(first.payload,'target/debug/cipherlint');
 const b=readFileSync(report,'utf8');
 const put=(bin,op,id)=>{const x=call(bin,['storage','put',store,op,id],b);assert.equal(x.status,0,x.stderr);};
 const get=(bin,id)=>{const x=call(bin,['storage','get',store,id]);assert.equal(x.status,0,x.stderr);assert.equal(x.stdout,b);};
 put(exe,'c35-old-op','c35-old-report');
 assert.equal(run(flags(priorArchive),2).code,'stale_or_replayed_revision');
 seal(2);const second=run(flags());assert.equal(state().floor,2);
 const newExe=join(second.payload,'target/debug/cipherlint');get(newExe,'c35-old-report');
 put(newExe,'c35-new-op','c35-new-report');get(exe,'c35-new-report');
 const oldSig=readFileSync(signature);
 seal(1,priorArchive,priorCommit,priorTree);assert.equal(run(flags(priorArchive),2).code,'stale_or_replayed_revision');assert.equal(state().floor,2);
 seal(3,priorArchive,priorCommit,priorTree);
 const rolled=run([...flags(priorArchive,root,'rollback'),'--compatibility-confirmed']);
 assert.equal(rolled.status,'rollback_candidate');assert.equal(state().floor,3);
 const rolledExe=join(rolled.payload,'target/debug/cipherlint');
 get(rolledExe,'c35-old-report');get(rolledExe,'c35-new-report');
 assert.equal(run(flags(priorArchive),2).code,'stale_or_replayed_revision');
 assert.ok(statSync(exe).isFile());assert.equal(digest(readFileSync(archive)),hash);
 // Actual SIGKILL at each transaction boundary and a real small tmpfs.
 seal(4);
 const recovery=call('/usr/bin/python3',['-I','-B','tests/release/installer-recovery.py',root,archive,evidence,signature,key,disk]);
 assert.equal(recovery.status,0,recovery.stderr);console.log(recovery.stdout.trim());
 assert.equal(state().floor,4);get(rolledExe,'c35-new-report');
 console.log('C35_SIGNED_UPGRADE_ROLLBACK_CANDIDATE_PASS '+JSON.stringify({archive_sha256:hash,prior_archive_sha256:priorHash,revision_floor:4,source_commit:commit,source_tree:tree,prior_commit:priorCommit,prior_tree:priorTree,report_sha256:digest(b),distinct_source_packages:true,distinct_engine_binaries:digest(readFileSync(exe))!==digest(readFileSync(newExe)),newer_report_preserved:true,production_key:false}));
}finally{rmSync(d,{recursive:true,force:true});}
