// SPDX-License-Identifier: Apache-2.0
// Actual CLI process benchmark. Target acceptance needs a dedicated cgroup v2
// service and at least 4 GiB free on the isolated benchmark filesystem.
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {readFile,writeFile,mkdir,mkdtemp,rm,stat,statfs,access} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {resolve,join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {performance} from 'node:perf_hooks';
import os from 'node:os';
const exec=promisify(execFile),root=fileURLToPath(new URL('../',import.meta.url));
const hash=b=>createHash('sha256').update(b).digest('hex');
const need=(ok,code)=>{if(!ok)throw Error(code)};
const env={PATH:'/usr/bin:/bin',LANG:'C.UTF-8',LC_ALL:'C.UTF-8'};
const SCENARIO={schema_version:1,version:'1.0.0',target:{cpu:2,memory_bytes:2147483648,min_free_disk_bytes:4294967296,swap_bytes:0},file_bytes:4096,analysis_file_limit:128,parser_file_limit:512,deadline_ms:120000,repetitions:3,scales:[2,32,128],smoke_scales:[2,8],saturation:2,overload:{files:129,oversize_bytes:2097153,deadline_ms:1}};
const sha=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const oid=s=>typeof s==='string'&&/^[a-f0-9]{40}$/.test(s);
function canonical(v){return Array.isArray(v)?v.map(canonical):v&&typeof v==='object'?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v}
function options(argv){
 const v={};for(let i=0;i<argv.length;i+=2){const k=argv[i];need(['--binary','--work-dir','--profile','--scenario','--source-commit','--source-tree','--source-identity','--binary-sha256'].includes(k)&&argv[i+1]&&!Object.hasOwn(v,k),'invalid_arguments');v[k]=argv[i+1]}
 need(v['--binary']&&v['--work-dir']&&['target','smoke'].includes(v['--profile']),'invalid_arguments');return v
}
async function bounded(path,cap){const s=await stat(path);need(s.isFile()&&s.size<=cap,'invalid_fixture');const b=await readFile(path);need(b.length===s.size,'invalid_fixture');return b}
async function free(path){const s=await statfs(path,{bigint:true});return Number(s.bavail*s.bsize)}
async function group(){
 const c=(await readFile('/proc/self/cgroup','utf8')).split('\n').find(l=>l.startsWith('0::'));need(c,'cgroup_unavailable');
 const path=resolve('/sys/fs/cgroup','.'+c.slice(3));need(path.startsWith('/sys/fs/cgroup/'),'cgroup_unavailable');
 const read=async n=>(await readFile(join(path,n),'utf8')).trim();
 const [cpu,memory,swap,cpus]=await Promise.all(['cpu.max','memory.max','memory.swap.max','cpuset.cpus.effective'].map(read));
 const [quota,period]=cpu.split(' ').map(Number);
 const count=cpus.split(',').reduce((sum,s)=>{const [a,b=a]=s.split('-').map(Number);return sum+b-a+1},0);
 const sample=async()=>{const [usage,peak,events]=await Promise.all(['cpu.stat','memory.peak','memory.events'].map(read));const values=s=>Object.fromEntries(s.split('\n').map(l=>{const [k,v]=l.split(' ');return [k,Number(v)]}));return {cpu_usec:values(usage).usage_usec,memory_peak_bytes:Number(peak),oom_kill:values(events).oom_kill}};
 return {quota,period,memory:Number(memory),swap:Number(swap),cpus:count,sample}
}
function pad(seed,n){const b=Buffer.concat([seed,Buffer.from('#'+' '.repeat(n-seed.length-2)+'\n')]);need(b.length===n,'invalid_fixture');return b}
async function main(){
 const a=options(process.argv.slice(2)),profile=a['--profile'],binary=resolve(a['--binary']),work=resolve(a['--work-dir']);
 need(process.platform==='linux'&&process.arch==='x64','unsupported_platform');
 const scenario=await bounded(resolve(a['--scenario']??join(root,'tests/scenarios/target-workload.json')),65536);
 let parsed;try{parsed=JSON.parse(scenario)}catch{throw Error('invalid_scenario')}need(JSON.stringify(canonical(parsed))===JSON.stringify(canonical(SCENARIO)),'invalid_scenario');
 const fixtures={};for(const n of ['safe.py','safe.php','unsafe.py'])fixtures[n]=await bounded(join(root,'tests/fixtures/cipherlint/C28',n),4096);
 let binary_sha256;try{binary_sha256=hash(await bounded(binary,96*1024*1024));await access(binary)}catch{throw Error('binary_unavailable')}
 const git=async args=>(await exec('git',args,{cwd:root,timeout:10000,maxBuffer:4096})).stdout.trim();
 const commit=a['--source-commit']??await git(['rev-parse','HEAD']),tree=a['--source-tree']??await git(['rev-parse','HEAD^{tree}']);
 const source=a['--source-identity']??(await exec('/usr/bin/python3',['-I','-B',join(root,'scripts/source_identity.py')],{timeout:30000,maxBuffer:4096})).stdout.trim();
 need(oid(commit)&&oid(tree)&&/^sha256:[a-f0-9]{64}$/.test(source),'invalid_source_identity');
 if(profile==='target')need(a['--source-commit']&&a['--source-tree']&&a['--source-identity']&&sha(a['--binary-sha256'])&&binary_sha256===a['--binary-sha256'],'binary_digest_mismatch');
 try{await access('/usr/bin/time');await access('/usr/bin/sha256sum');await access(binary)}catch{throw Error('provider_unavailable')}
 const diskBefore=await free(work);let cg=null,first=null;
 if(profile==='target'){
  cg=await group();need(cg.quota===2*cg.period&&cg.period>0&&cg.cpus===2&&cg.memory===SCENARIO.target.memory_bytes&&cg.swap===0&&diskBefore>=SCENARIO.target.min_free_disk_bytes,'target_profile_mismatch');
  first=await cg.sample();
 }
 const dir=await mkdtemp(join(work,'c28-'));let seq=0;const samples=[];
 try{
  const invoke=async(label,args,input,expected,files=0,bytes=0)=>{
   const path=join(dir,'time-'+(++seq));const begin=performance.now();let stdout,exit=0;
   // Explicit stdin and argv, never shell interpolation.
   const {spawn}=await import('node:child_process');
   const child=spawn('/usr/bin/time',['-f','%U %S %M','-o',path,binary,...args],{cwd:dir,env,stdio:['pipe','pipe','pipe'],detached:true});
   const out=[],err=[];let count=0,errCount=0,overflow=false;
   const kill=()=>{try{process.kill(-child.pid,'SIGKILL')}catch{}};
   child.stdout.on('data',b=>{count+=b.length;if(count>1048576){overflow=true;kill()}else out.push(b)});
   child.stderr.on('data',b=>{errCount+=b.length;if(errCount>65536){overflow=true;kill()}else err.push(b)});
   child.stdin.on('error',()=>{});child.stdin.end(input);
   let timed=false;const timer=setTimeout(()=>{timed=true;kill()},135000);
   try{exit=await new Promise((ok,fail)=>{child.once('error',fail);child.once('close',(code,signal)=>{if(signal)fail(Error('benchmark_child_signal'));else ok(code)})})}finally{clearTimeout(timer)}
   const wall_ms=Math.max(1,Math.round(performance.now()-begin));need(!overflow&&!timed&&exit===expected.exit,'unexpected_engine_exit');
   stdout=Buffer.concat(out);const metrics=(await readFile(path,'utf8')).trim().split('\n').at(-1).split(/\s+/).map(Number);
   need(metrics.length===3&&metrics.every(Number.isFinite)&&metrics.every(n=>n>=0)&&metrics[2]>0,'measurement_unavailable');
   let result=null;
   if(expected.text)need(stdout.toString().trim()===expected.text,'unexpected_engine_output');
   else if(expected.digest)need(sha(stdout.toString().trim()),'invalid_rule_digest');
   else {
    result=JSON.parse(stdout);need(result.scan_performed===false&&result.exit_code===exit&&result.status===expected.status,'unexpected_engine_outcome');
    if(expected.code)need(result.code===expected.code,'unexpected_error_code');
    if(expected.kind)need(result.kind===expected.kind,'unexpected_engine_kind');
    if(expected.findings!==undefined)need(result.findings.length===expected.findings&&result.findings.every(f=>f.rule_id==='tls-verification-disabled'),'unexpected_findings');
    if(expected.parsed!==undefined)need(result.coverage.parsed===expected.parsed,'unexpected_coverage');
   }
   const sample={label,exit_code:exit,status:result?.status??'ok',code:result?.code??null,files,bytes,wall_ms,cpu_user_ms:Math.round(metrics[0]*1000),cpu_system_ms:Math.round(metrics[1]*1000),max_process_rss_kib:metrics[2],output_bytes:stdout.length,output_sha256:hash(stdout)};
   samples.push(sample);await rm(path);return {sample,stdout};
  };
  await invoke('startup-first',['--version'],Buffer.alloc(0),{exit:0,text:'cipherlint 0.1.0'});
  for(let i=0;i<3;i++)await invoke('startup-repeat',['--version'],Buffer.alloc(0),{exit:0,text:'cipherlint 0.1.0'});
  const digest=(await invoke('rule-provider',['findings-digest'],Buffer.alloc(0),{exit:0,digest:true})).stdout.toString().trim();
  const src=join(dir,'src');let fixtureDisk=0;
  const config=(langs=['php','python'],deadline=SCENARIO.deadline_ms)=>Buffer.from(JSON.stringify({schema_version:'1',request_id:'c28-workload',targets:['src'],languages:langs,rule_pack_digest:digest,limits:{max_file_bytes:2097152,max_total_bytes:104857600,max_files:10000,deadline_ms:deadline}}));
  const args=cmd=>[cmd,'--config','-','--root',dir];
  const writeCorpus=async n=>{await rm(src,{recursive:true,force:true});await mkdir(src);let allocated=0;for(let i=0;i<n;i++){const ext=i%2===0?'py':'php',seed=i===0?fixtures['unsafe.py']:fixtures['safe.'+ext],p=join(src,String(i).padStart(4,'0')+'.'+ext);await writeFile(p,pad(seed,4096));allocated+=(await stat(p)).blocks*512}fixtureDisk=Math.max(fixtureDisk,allocated)};
  let accepted,largest=profile==='target'?128:8;
  for(const n of (profile==='target'?SCENARIO.scales:SCENARIO.smoke_scales)){
   await writeCorpus(n);
   for(const [lang,cmd] of [['php','parse-php'],['python','parse-python']]){
    for(let i=0;i<SCENARIO.repetitions;i++)await invoke('parser-'+lang+'-'+n,args(cmd),config([lang]),{exit:0,status:'parsed',kind:lang+'-syntax',parsed:n/2},n/2,n/2*4096);
   }
   for(let i=0;i<SCENARIO.repetitions;i++){
    const a=await invoke('analysis-'+n,args('check-findings'),config(),{exit:0,status:'evaluated',kind:'stable-findings',findings:1,parsed:n},n,n*4096);
    if(i===0)accepted=a.stdout;else need(a.stdout.equals(accepted),'restart_invariant_failed');
   }
  }
  const expected={exit:0,status:'evaluated',kind:'stable-findings',findings:1,parsed:largest};
  const start=performance.now();
  const pair=await Promise.all([0,1].map(()=>invoke('saturation-'+largest,args('check-findings'),config(),expected,largest,largest*4096)));
  const saturation_wall_ms=Math.max(1,Math.round(performance.now()-start));
  need(pair.every(p=>p.stdout.equals(accepted)),'saturation_invariant_failed');
  await writeCorpus(129);
  await invoke('over-file-count',args('check-findings'),config(),{exit:3,status:'error',code:'file_limit'},129,129*4096);
  await writeCorpus(2);await writeFile(join(src,'0000.py'),Buffer.alloc(2097153,32));fixtureDisk=Math.max(fixtureDisk,((await stat(join(src,'0000.py'))).blocks+(await stat(join(src,'0001.php'))).blocks)*512);
  await invoke('over-file-size',args('check-findings'),config(),{exit:3,status:'error',code:'file_size_limit'},2,2097153+4096);
  await writeCorpus(largest);
  await invoke('deadline',args('check-findings'),config(['php','python'],1),{exit:4,status:'error',code:'deadline_exceeded'},largest,largest*4096);
  await invoke('cancel',[...args('check-findings'),'--cancel'],config(),{exit:4,status:'error',code:'cancelled'},largest,largest*4096);
  const marker=join(dir,'executed'),markerSource='open('+JSON.stringify(marker)+', "w").write("unsafe")\n';await writeFile(join(src,'marker.py'),markerSource);
  await invoke('no-execution',args('parse-python'),config(['python']),{exit:0,status:'parsed',kind:'python-syntax',parsed:largest/2+1},largest/2+1,largest/2*4096+Buffer.byteLength(markerSource));
  let exists=true;try{await access(marker)}catch{exists=false}need(!exists,'source_executed');await rm(join(src,'marker.py'));
  const recovery=await invoke('recovery',args('check-findings'),config(),expected,largest,largest*4096);need(recovery.stdout.equals(accepted),'recovery_invariant_failed');
  need(hash(await bounded(binary,96*1024*1024))===binary_sha256,'binary_changed');
  const last=cg?await cg.sample():null;
  if(last)need(last.oom_kill===first.oom_kill&&last.memory_peak_bytes>0&&last.memory_peak_bytes<=cg.memory,'target_resource_failure');
  const result={schema_version:'1',kind:'performance-evaluation',status:'measured',profile,dataset_version:SCENARIO.version,source_commit:commit,source_tree:tree,source_identity:source,binary_sha256,rule_pack_digest:digest,scenario_sha256:hash(scenario),fixture_sha256:Object.fromEntries(Object.entries(fixtures).map(([k,v])=>[k,hash(v)])),hardware:{os:os.type(),kernel:os.release(),arch:os.arch(),cpu_model:os.cpus()[0]?.model??'unknown',node:process.version,available_cpus:os.availableParallelism(),cpu_quota:cg?cg.quota/cg.period:null,memory_max_bytes:cg?cg.memory:null,swap_max_bytes:cg?cg.swap:null,free_disk_before_bytes:diskBefore,free_disk_after_bytes:await free(work),fixture_peak_allocated_bytes:fixtureDisk,cgroup_cpu_usec:last?last.cpu_usec-first.cpu_usec:null,cgroup_memory_peak_bytes:last?last.memory_peak_bytes:null,cgroup_oom_kills:last?last.oom_kill-first.oom_kill:null},samples,saturation_wall_ms,recovery_sha256:recovery.sample.output_sha256,scanner_ready:false,scan_performed:false};
  process.stdout.write(JSON.stringify(result)+'\n');
 }finally{await rm(dir,{recursive:true,force:true})}
}
main().catch(e=>{process.stderr.write(JSON.stringify({schema_version:'1',kind:'performance-error',status:'error',code:String(e.message).match(/^[a-z_]+$/)?e.message:'benchmark_failed',scanner_ready:false})+'\n');process.exitCode=2});
