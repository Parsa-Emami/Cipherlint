// SPDX-License-Identifier: Apache-2.0
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {stat,realpath,statfs} from 'node:fs/promises';
import {resolve,relative,isAbsolute} from 'node:path';
import {binary as defaultBinary,validateEngineHealth} from './engine-runtime.mjs';
const exec=promisify(execFile);
const env={PATH:'/usr/bin:/bin',LANG:'C.UTF-8',LC_ALL:'C.UTF-8'};
const run=async(binary,args)=>{
 try{return {code:0,stdout:(await exec(binary,args,{env,timeout:1800,killSignal:'SIGKILL',maxBuffer:4096,encoding:'utf8'})).stdout}}
 catch(e){return {code:Number.isInteger(e.code)?e.code:null,stdout:typeof e.stdout==='string'?e.stdout:''}}
};
const exact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join(',')===keys.split(',').sort().join(',');
const item=(id,status,code)=>({id,status,code});
const errorCodes=new Set(['unauthorized','writer_busy','corrupt_store','storage_limit','disk_full','io_error','provider_unavailable','commit_uncertain']);
export async function webCheck(root){
 try{const index=await realpath(resolve(root,'index.html')),r=relative(resolve(root),index);if(r==='..'||r.startsWith('../')||isAbsolute(r)||!(await stat(index)).isFile())throw Error();return item('web','ready','ok')}
 catch{return item('web','not_ready','web_missing')}
}
export async function diagnostics({root,engineHealth,storeRoot,binary=defaultBinary}){
 const web=await webCheck(root);
 let engine=item('engine','not_ready','engine_unavailable');
 try{if(engineHealth){validateEngineHealth(await engineHealth());engine=item('engine','ready','ok')}}catch{}
 let providers=item('providers','not_ready','provider_unavailable');
 let storage=item('storage','not_configured','storage_not_configured');
 let resources=item('resources','not_ready','resource_unavailable');
 if(engine.status==='ready'){
  const [probe,pack,store]=await Promise.all([run(binary,['diagnose']),run(binary,['findings-digest']),storeRoot?run(binary,['diagnose','--store',storeRoot]):Promise.resolve(null)]);
  try{const v=JSON.parse(probe.stdout);if(exact(v,'schema_version,kind,status,engine_version,grammars,hash_provider,resource_limits,scanner_ready')&&v.schema_version==='1'&&v.kind==='engine-diagnostics'&&v.engine_version==='0.1.0'&&v.scanner_ready===false&&[v.grammars,v.hash_provider,v.resource_limits].every(x=>typeof x==='boolean')&&v.status===(v.grammars&&v.hash_provider&&v.resource_limits?'ready':'not_ready')&&probe.code===(v.status==='ready'?0:3)){
   if(v.grammars&&v.hash_provider&&pack.code===0&&/^[a-f0-9]{64}\n$/.test(pack.stdout))providers=item('providers','ready','ok');
   if(v.resource_limits)resources=item('resources','ready','ok');
  }}catch{}
  if(store){storage=item('storage','not_ready','storage_unavailable');try{const v=JSON.parse(store.stdout);if(exact(v,'schema_version,kind,status,code,records,bytes,scanner_ready')&&v.schema_version==='1'&&v.kind==='storage-diagnostics'&&v.scanner_ready===false){
   if(store.code===0&&v.status==='ready'&&v.code==='ok'&&Number.isSafeInteger(v.records)&&v.records>=0&&v.records<128&&Number.isSafeInteger(v.bytes)&&v.bytes>=0&&v.bytes<16777216)storage=item('storage','ready','ok');
   else if(store.code===3&&v.status==='not_ready'&&v.records===null&&v.bytes===null&&errorCodes.has(v.code))storage=item('storage','not_ready',v.code);
  }}catch{}}
 }else if(storeRoot)storage=item('storage','not_ready','storage_unavailable');
 let freeDiskBytes=null;try{const s=await statfs(storeRoot??root,{bigint:true});const n=Number(s.bavail*s.bsize);if(Number.isSafeInteger(n)&&n>=0)freeDiskBytes=n}catch{}
 // The measured hardware target is advisory, not proof of a full scan.
 const checks=[web,engine,providers,storage,resources];
 return {schema_version:'1',kind:'readiness-diagnostics',status:checks.every(c=>c.status==='ready')?'ready':'not_ready',checks,free_disk_bytes:freeDiskBytes,scanner_ready:false};
}
// A single in-flight probe and short result cache bound local polling load.
// No operator paths, tokens, report bytes or subprocess stderr leave this module.
export function createDiagnostics(options){
 let active=null,last=null,at=0;
 return async()=>{if(last&&performance.now()-at<1000)return last;if(!active)active=diagnostics(options).then(v=>{last=v;at=performance.now();return v}).finally(()=>{active=null});return active};
}
