// SPDX-License-Identifier: Apache-2.0
// Offline maintainer utility. No production key is included or generated.
import {createHash,createPrivateKey,createPublicKey,sign} from 'node:crypto';
import {constants,openSync,closeSync,fstatSync,readSync,writeFileSync,lstatSync,mkdirSync,realpathSync} from 'node:fs';
import {resolve,join,dirname} from 'node:path';
import {canonicalEvidence,verifyRelease} from './verify-release.mjs';
const need=(ok,code)=>{if(!ok)throw Error(code);};
const digest=b=>createHash('sha256').update(b).digest('hex');
function read(path,cap,secret=false){
 const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
 try{
  const st=fstatSync(fd);need(st.isFile()&&st.size>0&&st.size<=cap,'invalid_input');
  if(secret)need(st.uid===process.getuid()&&st.nlink===1&&(st.mode&0o077)===0,'unsafe_private_key');
  const b=Buffer.alloc(st.size);let off=0;
  while(off<b.length){const n=readSync(fd,b,off,b.length-off,null);need(n>0,'input_changed');off+=n;}
  const last=fstatSync(fd);need(last.size===st.size&&last.mtimeMs===st.mtimeMs&&last.ctimeMs===st.ctimeMs,'input_changed');
  return b;
 }finally{closeSync(fd);}
}
try{
 const [archive,commit,tree,rev,expires,keyPath,outArg]=process.argv.slice(2);
 need(process.argv.length===9&&archive&&keyPath&&outArg&&/^[0-9a-f]{40}$/.test(commit)&&/^[0-9a-f]{40}$/.test(tree)&&/^[1-9][0-9]*$/.test(rev)&&/^[1-9][0-9]*$/.test(expires),'invalid_arguments');
 const revision=Number(rev),expires_at=Number(expires),issued_at=Date.now();
 need(Number.isSafeInteger(revision)&&Number.isSafeInteger(expires_at)&&expires_at>issued_at,'invalid_revision_or_expiry');
 const out=resolve(outArg),parent=dirname(out),p=lstatSync(parent);
 need(realpathSync(parent)===parent&&p.isDirectory()&&p.uid===process.getuid()&&(p.mode&0o077)===0,'unsafe_output_parent');
 const bytes=read(archive,256*1024*1024),key=createPrivateKey(read(keyPath,16384,true));
 need(key.asymmetricKeyType==='ed25519','unsupported_signer');
 const pub=createPublicKey(key),fp=digest(pub.export({format:'der',type:'spki'}));
 const evidence=canonicalEvidence({archive_bytes:bytes.length,archive_sha256:digest(bytes),expires_at,issued_at,project:'CipherLint',revision,schema_version:1,source_commit:commit,source_tree:tree,target:'x86_64-unknown-linux-gnu'});
 mkdirSync(out,{mode:0o700}); // existing output is never overwritten
 const evidencePath=join(out,'evidence.json'),signaturePath=join(out,'signature'),publicPath=join(out,'public.pem');
 for(const [path,value] of [[evidencePath,evidence],[signaturePath,sign(null,evidence,key)],[publicPath,pub.export({format:'pem',type:'spki'})]])writeFileSync(path,value,{flag:'wx',mode:0o400});
 const result=verifyRelease({archive,evidence:evidencePath,signature:signaturePath,trustedKey:publicPath,trustedFingerprint:fp,minimumRevision:revision-1});
 console.log(JSON.stringify({...result,status:'signed_candidate',notice:'Distribute the trusted fingerprint independently; signing is not publication or phase certification.'}));
}catch{console.error(JSON.stringify({status:'error',code:'signing_failed'}));process.exitCode=2;}
