// SPDX-License-Identifier: Apache-2.0
// Ephemeral CI evidence integrity; caller must separately trust the public key and expected revision.
import {createHash,sign,verify,createPublicKey} from 'node:crypto';
export const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
export const requiredSuites=Object.freeze(['source','toolchain','resources','setup','setup-offline','rust-discovery','rust','runtime-lifecycle','contracts','storage','runtime-integration','enospc','browser']);
const exact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join(',')===[...keys].sort().join(',');
const hex=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const git=v=>typeof v==='string'&&/^[0-9a-f]{40}$/.test(v);
function require(ok,reason){if(!ok)throw Error(reason);}
export function verifyProof(envelope,{trustedKey,expected,acceptedRevision=0,now=Date.now(),logs,fixtures}){
 require(exact(envelope,['payload','signature'])&&typeof envelope.payload==='string'&&envelope.payload.length<=65536&&typeof envelope.signature==='string'&&/^[A-Za-z0-9+/]{86}==$/.test(envelope.signature),'invalid envelope');
 require(trustedKey,'untrusted signer');
 const key=createPublicKey(trustedKey);require(key.asymmetricKeyType==='ed25519','untrusted signer');
 require(verify(null,Buffer.from(envelope.payload),key,Buffer.from(envelope.signature,'base64')),'invalid signature');
 const p=JSON.parse(envelope.payload);
 require(exact(p,['schema_version','purpose','commit','tree','source_identity','revision','issued_at','expires_at','suites','fixtures','scanner_ready']),'invalid payload');
 require(p.schema_version===1&&p.purpose==='ephemeral-runtime-ci'&&p.scanner_ready===false,'invalid scope');
 require(git(p.commit)&&git(p.tree)&&typeof p.source_identity==='string'&&/^sha256:[a-f0-9]{64}$/.test(p.source_identity),'invalid source');
 require(p.commit===expected.commit&&p.tree===expected.tree&&p.source_identity===expected.source_identity,'wrong source');
 require(Number.isSafeInteger(p.revision)&&p.revision===expected.revision&&p.revision>acceptedRevision,'stale or replayed revision');
 require(Number.isSafeInteger(p.issued_at)&&Number.isSafeInteger(p.expires_at)&&p.issued_at<=now&&p.expires_at>now&&p.expires_at>p.issued_at&&p.expires_at-p.issued_at<=3600000,'expired or invalid evidence');
 require(Array.isArray(p.suites)&&p.suites.length===requiredSuites.length&&p.suites.every((s,i)=>exact(s,['name','exit_code','sha256'])&&s.name===requiredSuites[i]&&s.exit_code===0&&hex(s.sha256)),'missing or failed suite');
 for(const s of p.suites){require(logs instanceof Map&&logs.has(s.name)&&digest(logs.get(s.name))===s.sha256,'missing or modified suite evidence');}
 require(p.fixtures&&typeof p.fixtures==='object'&&!Array.isArray(p.fixtures)&&fixtures instanceof Map&&fixtures.size>0&&Object.keys(p.fixtures).length===fixtures.size,'missing fixture evidence');
 for(const [path,bytes] of fixtures){require(Object.hasOwn(p.fixtures,path)&&hex(p.fixtures[path])&&digest(bytes)===p.fixtures[path],'missing or modified fixture evidence');}
 return Object.freeze({revision:p.revision,source_identity:p.source_identity,verified:true});
}
export function signProof(payload,privateKey){
 const wire=JSON.stringify(payload);
 return {payload:wire,signature:sign(null,Buffer.from(wire),privateKey).toString('base64')};
}
