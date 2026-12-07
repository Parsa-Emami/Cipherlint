// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync,spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdtemp,mkdir,readFile,writeFile,readdir,rm,symlink,chmod} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {binary,launchEngine,root} from '../../scripts/engine-runtime.mjs';
import {createWebServer} from '../../scripts/serve-web.mjs';
import {validateReadinessReport} from '../../apps/web/src/lib/readiness-report.mjs';
const sentinel=JSON.parse(await readFile(new URL('../fixtures/cipherlint/C29/sentinels.json',import.meta.url)));
const fixture=JSON.parse(await readFile(new URL('../fixtures/cipherlint/C29/expected.json',import.meta.url)));
const report=await readFile(new URL('../fixtures/cipherlint/C05/report.json',import.meta.url));
const env={PATH:'/usr/bin:/bin',CIPHERLINT_RUNTIME_TOKEN:sentinel.credential,PRIVATE_TEST_SENTINEL:sentinel.content};
const call=(args,input)=>{const p=spawnSync(binary,args,{input,env,timeout:6000,maxBuffer:1048576});assert.ifError(p.error);return p};
const safe=wire=>{assert.ok(Buffer.byteLength(wire)<=4096);for(const value of Object.values(sentinel))assert.ok(!wire.includes(value),'diagnostic disclosure');return wire};
const result=(p,code)=>{assert.equal(p.status,code);safe(p.stderr.toString());return JSON.parse(safe(p.stdout.toString()))};
const config={projectId:'test-project',apiBasePath:'/api',engineEnabled:false,maxPreviewBytes:1048576,diagnosticsVersion:1};
const snapshot=async path=>Object.fromEntries(await Promise.all((await readdir(path)).sort().map(async n=>[n,(await readFile(join(path,n))).toString('base64')])));
async function serve(t,options){const s=createWebServer({config,projectId:'test-project',...options});s.listen(0,'127.0.0.1');await once(s,'listening');t.after(async()=>{s.closeAllConnections();await new Promise(r=>s.close(r));});return 'http://127.0.0.1:'+s.address().port}
const get=async(base,status)=>{const r=await fetch(base+'/api/v1/diagnostics/readiness',{signal:AbortSignal.timeout(6000)});assert.equal(r.status,status);assert.equal(r.headers.get('cache-control'),'no-store');const v=validateReadinessReport(JSON.parse(safe(await r.text())));assert.deepEqual(v.checks.map(x=>x.id),fixture.checks);return v};
const check=(v,id)=>v.checks.find(c=>c.id===id);
test('C29 actual engine and storage diagnostics are observational, bounded and restart-safe',async t=>{
 const dir=await mkdtemp(join(tmpdir(),sentinel.private_path+'-'));t.after(()=>rm(dir,{recursive:true,force:true}));
 const store=join(dir,'store'),empty=join(dir,'empty'),missing=join(dir,'missing');await mkdir(empty,{mode:0o700});
 assert.equal(result(call(['diagnose']),0).hash_provider,true);
 assert.equal(result(call(['diagnose','--store',missing]),3).status,'not_ready');
 assert.equal(result(call(['diagnose','--store',empty]),3).status,'not_ready');assert.deepEqual(await readdir(empty),[]);
 assert.equal(call(['storage','put',store,'op','accepted'],report).status,0);
 const before=await snapshot(store),healthy=result(call(['diagnose','--store',store]),0);
 assert.equal(healthy.records,1);assert.equal(healthy.bytes,report.length);assert.deepEqual(await snapshot(store),before);
 const stage=join(store,'manifest.stage');await writeFile(stage,sentinel.content,{mode:0o600});const staged=await snapshot(store);
 assert.equal(result(call(['diagnose','--store',store]),3).code,fixture.staged);assert.deepEqual(await snapshot(store),staged);await rm(stage);
 const blob=Object.keys(before).find(n=>n.startsWith('blob-'));await writeFile(join(store,blob),sentinel.content);const corrupt=await snapshot(store);
 assert.equal(result(call(['diagnose','--store',store]),3).code,fixture.corrupt);assert.deepEqual(await snapshot(store),corrupt);await writeFile(join(store,blob),Buffer.from(before[blob],'base64'));
 const manifest=join(store,'manifest.json');await writeFile(manifest,'{"bad":');const broken=await snapshot(store);assert.equal(result(call(['diagnose','--store',store]),3).code,'corrupt_store');assert.deepEqual(await snapshot(store),broken);await writeFile(manifest,Buffer.from(before['manifest.json'],'base64'));
 await chmod(store,0o755);assert.equal(result(call(['diagnose','--store',store]),3).code,'unauthorized');await chmod(store,0o700);
 const link=join(dir,'link');await symlink(store,link);assert.equal(result(call(['diagnose','--store',link]),3).code,'unauthorized');
 const locker=spawn('/usr/bin/flock',['-x',join(store,'writer.lock'),'/bin/sh','-c','echo LOCKED; read line'],{stdio:['pipe','pipe','pipe']});const closed=once(locker,'close');
 try{const [d]=await once(locker.stdout,'data');assert.match(d.toString(),/LOCKED/);assert.equal(result(call(['diagnose','--store',store]),3).code,'writer_busy')}finally{locker.stdin.end();await closed}
 const web=join(dir,'web');await mkdir(web);await writeFile(join(web,'index.html'),'local');
 let engine=launchEngine();t.after(()=>engine.stop());const base=await serve(t,{root:web,engineHealth:()=>engine.health(),storeRoot:store});
 const v=await get(base,200);assert.equal(v.status,'ready');assert.equal((await fetch(base+'/readyz')).status,200);
 await engine.stop();await new Promise(r=>setTimeout(r,1100));const unavailable=await get(base,503);assert.equal(check(unavailable,'web').status,'ready');assert.equal(check(unavailable,'engine').code,'engine_unavailable');assert.equal((await fetch(base+'/healthz')).status,200);
 engine=launchEngine();await engine.health();await new Promise(r=>setTimeout(r,1100));assert.equal((await get(base,200)).status,'ready');
 assert.deepEqual(result(call(['diagnose','--store',store]),0),healthy);assert.deepEqual(await snapshot(store),before);
 assert.deepEqual(call(['storage','get',store,'accepted']).stdout,report);
 // A synthetic source file must not be read or executed by any diagnostics route.
 const marker=join(dir,'executed');await writeFile(join(dir,'untrusted.py'),'open('+JSON.stringify(marker)+',"w").write("x")\n');await get(base,200);assert.ok(!(await readdir(dir)).includes('executed'));
 console.log('C29_ACTUAL_READINESS_STORAGE_RESTART_PASS');
});
test('C29 web-only, missing assets, malformed reports and authority denial stay explicit',async t=>{
 const dir=await mkdtemp(join(tmpdir(),'c29-shell-'));t.after(()=>rm(dir,{recursive:true,force:true}));await writeFile(join(dir,'index.html'),'local');
 const base=await serve(t,{root:dir});const v=await get(base,503);assert.equal(check(v,'storage').code,fixture.unconfigured);assert.equal(check(v,'engine').status,'not_ready');assert.equal((await fetch(base+'/readyz')).status,200);
 assert.equal((await fetch(base+'/api/v1/diagnostics/readiness',{method:'POST'})).status,405);assert.equal((await fetch(base+'/api/v1/diagnostics/readiness',{headers:{Origin:'https://outside.invalid'}})).status,403);
 assert.throws(()=>validateReadinessReport({...v,status:'ready'}),/invalid_diagnostics/);assert.throws(()=>validateReadinessReport({...v,checks:[...v.checks.slice(0,4),{id:'resources',status:'ready',code:sentinel.content}]}),/invalid_diagnostics/);
 await rm(join(dir,'index.html'));await new Promise(r=>setTimeout(r,1100));assert.equal(check(await get(base,503),'web').code,'web_missing');assert.equal((await fetch(base+'/readyz')).status,503);
 console.log('C29_WEB_BOUNDARY_PASS');
});
