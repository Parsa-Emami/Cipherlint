// SPDX-License-Identifier: Apache-2.0
import {parseContractJson} from './domain-contract.mjs';
const need=v=>{if(!v)throw Error('invalid_contract')};
const exact=(v,keys)=>need(v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join(' ')===keys.split(' ').sort().join(' '));
const sha=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const int=(v,min=0,max=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(v)&&v>=min&&v<=max;
export function validatePerformanceReport(text){
 const v=parseContractJson(text);
 exact(v,'schema_version kind status profile dataset_version source_commit source_tree source_identity binary_sha256 rule_pack_digest scenario_sha256 fixture_sha256 hardware samples saturation_wall_ms recovery_sha256 scanner_ready scan_performed');
 need(v.schema_version==='1'&&v.kind==='performance-evaluation'&&v.status==='measured'&&['target','smoke'].includes(v.profile)&&v.dataset_version==='1.0.0'&&v.scanner_ready===false&&v.scan_performed===false);
 for(const k of ['source_commit','source_tree'])need(typeof v[k]==='string'&&/^[a-f0-9]{40}$/.test(v[k]));
 need(typeof v.source_identity==='string'&&/^sha256:[a-f0-9]{64}$/.test(v.source_identity));
 for(const k of ['binary_sha256','rule_pack_digest','scenario_sha256','recovery_sha256'])need(sha(v[k]));
 exact(v.fixture_sha256,'safe.py safe.php unsafe.py');need(Object.values(v.fixture_sha256).every(sha));
 const h=v.hardware;
 exact(h,'os kernel arch cpu_model node available_cpus cpu_quota memory_max_bytes swap_max_bytes free_disk_before_bytes free_disk_after_bytes fixture_peak_allocated_bytes cgroup_cpu_usec cgroup_memory_peak_bytes cgroup_oom_kills');
 need(h.os==='Linux'&&h.arch==='x64'&&['kernel','cpu_model','node'].every(k=>typeof h[k]==='string'&&h[k].length>0&&h[k].length<=256)&&int(h.available_cpus,1,4096));
 for(const k of ['free_disk_before_bytes','free_disk_after_bytes','fixture_peak_allocated_bytes'])need(int(h[k],1));
 const target=v.profile==='target',scales=target?[2,32,128]:[2,8],n=scales.at(-1);
 if(target){need(h.available_cpus===2&&h.cpu_quota===2&&h.memory_max_bytes===2147483648&&h.swap_max_bytes===0&&h.free_disk_before_bytes>=4294967296&&int(h.cgroup_cpu_usec,1)&&int(h.cgroup_memory_peak_bytes,1,2147483648)&&h.cgroup_oom_kills===0)}
 else for(const k of ['cpu_quota','memory_max_bytes','swap_max_bytes','cgroup_cpu_usec','cgroup_memory_peak_bytes','cgroup_oom_kills'])need(h[k]===null);
 const labels=new Map(),add=(label,count,exit,status,code,files,bytes)=>labels.set(label,{count,exit,status,code,files,bytes,seen:0,digest:null});
 add('startup-first',1,0,'ok',null,0,0);add('startup-repeat',3,0,'ok',null,0,0);add('rule-provider',1,0,'ok',null,0,0);
 for(const f of scales){for(const l of ['php','python'])add('parser-'+l+'-'+f,3,0,'parsed',null,f/2,f/2*4096);add('analysis-'+f,3,0,'evaluated',null,f,f*4096)}
 add('saturation-'+n,2,0,'evaluated',null,n,n*4096);add('over-file-count',1,3,'error','file_limit',129,129*4096);add('over-file-size',1,3,'error','file_size_limit',2,2097153+4096);
 add('deadline',1,4,'error','deadline_exceeded',n,n*4096);add('cancel',1,4,'error','cancelled',n,n*4096);add('no-execution',1,0,'parsed',null,n/2+1,null);add('recovery',1,0,'evaluated',null,n,n*4096);
 need(Array.isArray(v.samples)&&v.samples.length===(target?40:31)&&int(v.saturation_wall_ms,1,140000));
 for(const s of v.samples){
  exact(s,'label exit_code status code files bytes wall_ms cpu_user_ms cpu_system_ms max_process_rss_kib output_bytes output_sha256');
  const e=labels.get(s.label);need(e&&++e.seen<=e.count&&s.exit_code===e.exit&&s.status===e.status&&s.code===e.code&&s.files===e.files&&int(s.bytes,0,104857600)&&(e.bytes===null?s.bytes>n/2*4096:s.bytes===e.bytes));
  for(const k of ['wall_ms','max_process_rss_kib','output_bytes'])need(int(s[k],1,k==='wall_ms'?140000:k==='output_bytes'?1048576:2147483648));
  for(const k of ['cpu_user_ms','cpu_system_ms'])need(int(s[k],0,280000));need(sha(s.output_sha256));
  if(e.digest!==null)need(e.digest===s.output_sha256);e.digest=s.output_sha256;
 }
 need([...labels.values()].every(e=>e.count===e.seen));
 need(labels.get('analysis-'+n).digest===labels.get('saturation-'+n).digest&&labels.get('analysis-'+n).digest===labels.get('recovery').digest&&labels.get('recovery').digest===v.recovery_sha256);
 return v;
}
