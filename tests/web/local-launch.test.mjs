import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {createServer,createConnection} from 'node:net';
import {readFile,mkdtemp,mkdir,writeFile,copyFile,rm,access} from 'node:fs/promises';
import {once} from 'node:events';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {binary,root,launchEngine,validateEngineHealth} from '../../scripts/engine-runtime.mjs';
import {setup} from '../../scripts/oss-bootstrap.mjs';
const expected=JSON.parse(await readFile(new URL('../fixtures/cipherlint/C03/expected-health.json',import.meta.url)));
const bad=JSON.parse(await readFile(new URL('../fixtures/cipherlint/C03/invalid-health.json',import.meta.url)));
async function reserve(){const s=createServer();s.listen(0,'127.0.0.1');await once(s,'listening');return s;}
async function port(){const s=await reserve();const p=s.address().port;await new Promise(r=>s.close(r));return p;}
function waitExit(child){return new Promise((ok,fail)=>{const timer=setTimeout(()=>{child.kill('SIGKILL');fail(Error('Exit deadline'));},7000);child.once('exit',(code,signal)=>{clearTimeout(timer);ok({code,signal});});child.once('error',e=>{clearTimeout(timer);fail(e);});});}
function start(p){
 const child=spawn(process.execPath,['scripts/start-local.mjs','--port',String(p)],{cwd:root,stdio:['ignore','pipe','pipe']});
 let logs='';child.stderr.on('data',x=>logs+=x);
 const exited=waitExit(child);
 // Prevent an unhandled rejection if startup fails before the test awaits exit.
 exited.catch(()=>{});
 const ready=new Promise((ok,fail)=>{
   const timer=setTimeout(()=>{child.kill('SIGTERM');fail(Error('Startup deadline '+logs));},12000);let data='';
   child.stdout.on('data',chunk=>{data+=chunk;if(data.includes('\n')){clearTimeout(timer);try{ok(JSON.parse(data.split('\n')[0]));}catch(e){fail(e);}}});
   exited.then(()=>{clearTimeout(timer);fail(Error('Exited before ready '+logs));},fail);
 });ready.catch(()=>{});
 return {child,ready,exited,logs:()=>logs};
}
async function stop(s){if(s.child.exitCode===null&&s.child.signalCode===null)s.child.kill('SIGTERM');return s.exited;}
async function closed(p){await assert.rejects(fetch('http://127.0.0.1:'+p+'/readyz',{signal:AbortSignal.timeout(2000)}));}
function raw(p,command){return new Promise((ok,fail)=>{const s=createConnection({host:'127.0.0.1',port:p});let data='';s.setTimeout(2000,()=>{s.destroy();fail(Error('socket timeout'));});s.on('connect',()=>s.write(command));s.on('data',x=>data+=x);s.on('end',()=>ok(data));s.on('error',fail);});}
test('C03 version, real providers and strict health fixture',async()=>{
 assert.equal(spawnSync(binary,['--version'],{encoding:'utf8'}).stdout.trim(),'cipherlint 0.1.0');
 assert.notEqual(spawnSync(binary,['scan','untrusted.php']).status,0);
 assert.notEqual(spawnSync(binary,['serve'],{env:{...process.env,CIPHERLINT_RUNTIME_TOKEN:''}}).status,0);
 assert.throws(()=>validateEngineHealth(bad));
 const engine=launchEngine();try{assert.deepEqual(await engine.health(),expected);assert.equal(await raw(await engine.ready,'HEALTH '+'0'.repeat(64)+'\n'),'');assert.equal(await raw(await engine.ready,'SCAN arbitrary-source\n'),'');}finally{assert.equal((await engine.stop()).code,0);}
});
test('C03 real supervisor start, no source admission, graceful stop and restart',async()=>{
 for(let i=0;i<2;i++){
   const s=start(0);try{const info=await s.ready;const p=info.port;assert.ok(p>0);const base='http://127.0.0.1:'+p;
     assert.equal(info.runtimeReady,true);assert.deepEqual(await (await fetch(base+'/api/v1/engine/health')).json(),expected);
     assert.equal((await (await fetch(base+'/readyz')).json()).runtimeReady,true);
     assert.equal((await fetch(base+'/api/v1/scan')).status,503);
     assert.equal((await fetch(base+'/api/v1/scan',{method:'POST',body:'untrusted source'})).status,405);
     assert.equal((await stop(s)).code,0);await closed(p);
     assert.throws(()=>process.kill(info.enginePid,0),/ESRCH/);
   }finally{await stop(s);}
 }
});
test('C03 occupied web port fails and leaves original listener intact',async()=>{
 const s=await reserve();try{const run=start(s.address().port);assert.equal((await run.exited).code,1);assert.match(run.logs(),/EADDRINUSE|address already in use/i);assert.ok(s.listening);}finally{await new Promise(r=>s.close(r));}
});
test('C03 real engine crash shuts supervisor down; explicit restart recovers',async()=>{
 const first=start(0);try{const i=await first.ready;const p=i.port;process.kill(i.enginePid,'SIGKILL');assert.equal((await first.exited).code,1);await closed(p);}finally{await stop(first);}
 const second=start(0);try{assert.equal((await second.ready).runtimeReady,true);assert.equal((await stop(second)).code,0);}finally{await stop(second);}
});
test('C03 startup cancellation and parent EOF terminate real engine',async()=>{
 const child=launchEngine();try{await child.ready;assert.equal((await child.stop()).code,0);}finally{await child.stop();}
 const s=start(0);try{const info=await s.ready;s.child.kill('SIGINT');assert.equal((await s.exited).code,0);await closed(info.port);}finally{await stop(s);}
});
test('C03 missing prerequisite and partial setup fail explicitly',()=>{
 const prior=process.env.npm_execpath;process.env.npm_execpath??='test-npm';
 try{let calls=0;assert.throws(()=>setup(['--skip-install'],()=>{calls++;return {error:Error('ENOENT'),status:null};},'v24.19.0'),/rustup/);assert.equal(calls,1);
 calls=0;assert.throws(()=>setup(['--skip-install'],()=>({status:++calls===1?0:1}),'v24.19.0'),/npm run build/);assert.equal(calls,2);}
 finally{if(prior===undefined)delete process.env.npm_execpath;else process.env.npm_execpath=prior;}
});

test('C03 failed real setup clears stale marker and doctor refuses readiness',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'cipherlint-c03-'));
 try{
   await mkdir(join(dir,'scripts'));await mkdir(join(dir,'dist'));
   for(const name of ['oss-bootstrap.mjs','engine-runtime.mjs'])await copyFile(join(root,'scripts',name),join(dir,'scripts',name));
   const marker=join(dir,'dist/local-runtime.json');await writeFile(marker,'{"schemaVersion":1,"engine":"cipherlint","version":"0.1.0"}');
   const env={...process.env,PATH:dir};
   const check=spawnSync(process.execPath,['scripts/oss-bootstrap.mjs','setup','--check'],{cwd:dir,env,encoding:'utf8'});
   assert.equal(check.status,0,check.stderr);await access(marker);
   const result=spawnSync(process.execPath,['scripts/oss-bootstrap.mjs','setup','--skip-install'],{cwd:dir,env,encoding:'utf8'});
   assert.equal(result.status,1);assert.match(result.stderr,/Setup failed at rustup/);
   await assert.rejects(access(marker),/ENOENT/);
   const doctor=spawnSync(process.execPath,['scripts/oss-bootstrap.mjs','doctor'],{cwd:dir,env,encoding:'utf8'});
   assert.equal(doctor.status,1);assert.equal(JSON.parse(doctor.stdout).runtimePrepared,false);
 }finally{await rm(dir,{recursive:true,force:true});}
});
test('C03 cancellation during actual child startup terminates the process',async()=>{
 const e=launchEngine();const readiness=e.ready.catch(()=>null);
 const result=await e.stop();await readiness;assert.equal(result.code,0);
 assert.throws(()=>process.kill(e.child.pid,0),/ESRCH/);
});
test('C03 root Cargo lock preserves C02 exact dependency bytes',async()=>{
 const original=await readFile(join(root,'tools/c02-probe/Cargo.lock'),'utf8');
 const actual=await readFile(join(root,'Cargo.lock'),'utf8');
 const registryEntries=text=>text.split('[[package]]').filter(x=>x.includes('source = "registry+')).map(x=>x.replace(/\n "serde_derive",(?=\n\])/g,''));
 assert.deepEqual(registryEntries(actual),registryEntries(original));
 assert.match(actual,/name = "cipherlint-cli"/);
});
