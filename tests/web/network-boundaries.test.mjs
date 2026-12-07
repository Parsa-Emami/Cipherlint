// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import {connect} from 'node:net';
import {once} from 'node:events';
import {mkdtemp,mkdir,writeFile,rm,symlink,access,readFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {createWebServer} from '../../scripts/serve-web.mjs';
import {launchEngine,binary} from '../../scripts/engine-runtime.mjs';
const exp=JSON.parse(await readFile(new URL('../fixtures/cipherlint/C32/expected.json',import.meta.url)));
const config={projectId:'test-project',apiBasePath:'/api',engineEnabled:false,maxPreviewBytes:1048576,diagnosticsVersion:1};
function raw(port,wire,host='127.0.0.1'){
 return new Promise((ok,fail)=>{
  const s=connect({port,host});let bytes='';
  const timer=setTimeout(()=>{s.destroy();fail(Error('network deadline'))},4000);
  s.setEncoding('utf8');s.on('connect',()=>s.write(wire));s.on('data',b=>{bytes+=b;if(bytes.length>65536){s.destroy();fail(Error('response exceeds test bound'))}});
  s.on('error',e=>{if(e.code!=='ECONNRESET'){clearTimeout(timer);fail(e)}});
  s.on('close',()=>{clearTimeout(timer);ok(bytes)});
 });
}
async function start(root,engine,host='127.0.0.1'){
 const s=createWebServer({root,config,projectId:'test-project',engineHealth:engine?()=>engine.health():undefined});
 s.listen(0,host);await once(s,'listening');
 return {server:s,port:s.address().port,stop:()=>new Promise(r=>{s.close(r);s.closeAllConnections()})};
}
const status=v=>Number(/^HTTP\/1\.1 (\d+)/.exec(v)?.[1]??0);
const request=(port,path='/',extra='',method='GET',host='127.0.0.1:'+port)=>raw(port,method+' '+path+' HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n'+extra+'\r\n');
test('C32 actual HTTP authority, framing, cache, bounded file and engine restart',async t=>{
 const dir=await mkdtemp(join(tmpdir(),'c32-'));t.after(()=>rm(dir,{recursive:true,force:true}));
 const root=join(dir,'web');await mkdir(join(root,'assets'),{recursive:true});await writeFile(join(root,'index.html'),'<h1>local viewer</h1>');await writeFile(join(root,'assets','app-abcdefgh.js'),'export const ok=true;');await writeFile(join(root,'assets','large.js'),Buffer.alloc(8*1024*1024+1));await writeFile(join(dir,'private.txt'),'C32_PRIVATE_SENTINEL');await symlink(join(dir,'private.txt'),join(root,'assets','secret.js'));await symlink(join(root,'assets','app-abcdefgh.js'),join(root,'assets','alias.js'));
 let engine=launchEngine(),server;try{
  for(let iteration=0;iteration<2;iteration++){
   server=await start(root,engine);const p=server.port;
   const get=async(path,code)=>{const w=await request(p,path);assert.equal(status(w),code,path);assert.match(w,/cache-control: no-store/i);assert.doesNotMatch(w,/C32_PRIVATE_SENTINEL|access-control-allow-origin:/i);return w};
   for(const path of ['/','/assets/app-abcdefgh.js','/runtime-config.json','/healthz','/readyz','/api/v1/engine/health']){const w=await get(path,200);assert.match(w,/cross-origin-resource-policy: same-origin/i);assert.match(w,/cross-origin-opener-policy: same-origin/i)}
   await get('/api/v1/scan',exp.allowed.no_scan);await get('/api/v1/diagnostics/readiness',503);
   for(const path of ['/assets/secret.js','/assets/alias.js','/assets/large.js','/assets/unknown.js','/private.txt','/assets/app.js.map'])await get(path,404);
   const good=await request(p,'/','Origin: http://127.0.0.1:'+p+'\r\nSec-Fetch-Site: same-origin\r\n');assert.equal(status(good),200);
   for(const [header,code] of [['Origin: https://outside.invalid',exp.denied.foreign_origin],['Origin: null',403],['Sec-Fetch-Site: cross-site',exp.denied.cross_site],['Sec-Fetch-Site: same-site',403],['Forwarded: for=127.0.0.1',403],['X-Forwarded-Port: '+p,403],['Via: 1.1 proxy',403],['Host: outside.invalid',exp.denied.duplicate_header],['Content-Length: 1',exp.denied.body],['Transfer-Encoding: chunked',400]])assert.equal(status(await request(p,'/healthz',header+'\r\n')),code,header);
   assert.equal(status(await request(p,'/healthz','','GET','outside.invalid')),403);assert.equal(status(await request(p,'/healthz','','GET','127.0.0.1:'+(p===65535?p-1:p+1))),403);
   for(const path of ['//healthz','/api%2fv1%2fscan','/assets/%2e%2e/private.txt','/assets/%252e%252e/private.txt','/healthz?source=private','/assets/%00.js','http://127.0.0.1:'+p+'/healthz'])assert.equal(status(await request(p,path)),400,path);
   assert.equal(status(await request(p,'/api/v1/scan','','POST')),405);assert.equal(status(await request(p,'/api/v1/scan','Expect: 100-continue\r\nContent-Length: 1\r\n','POST')),417);
   assert.equal(await raw(p,'CONNECT 127.0.0.1:'+p+' HTTP/1.1\r\nHost: 127.0.0.1:'+p+'\r\n\r\n'),'');
   assert.equal(await raw(p,'GET / HTTP/1.1\r\nHost: 127.0.0.1:'+p+'\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n'),'');
   const malformed=await raw(p,'GET / HTTP/1.1\r\nHost: 127.0.0.1:'+p+'\r\nConnection: close\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n');assert.equal(status(malformed),400);
   const head=await request(p,'/','','HEAD');assert.equal(status(head),200);assert.equal(head.split('\r\n\r\n')[1],'');
   await rm(join(root,'index.html'));await get('/readyz',503);await writeFile(join(root,'index.html'),'<h1>local viewer</h1>');
   await server.stop();server=null;await engine.stop();engine=launchEngine();
  }
  const work=join(dir,'source');await mkdir(join(work,'src'),{recursive:true});const marker=join(dir,'executed');await writeFile(join(work,'src','case.py'),'open('+JSON.stringify(marker)+',"w").write("x")\n');const digest=spawnSync(binary,['findings-digest'],{encoding:'utf8',timeout:5000});assert.equal(digest.status,0);
  const cfg={schema_version:'1',request_id:'c32-local',targets:['src'],languages:['python'],rule_pack_digest:digest.stdout.trim(),limits:{max_file_bytes:2097152,max_total_bytes:104857600,max_files:8,deadline_ms:10000}};
  const scan=spawnSync(binary,['scan','--config','-','--root',work],{input:JSON.stringify(cfg),timeout:15000,maxBuffer:1048576});assert.ok([0,3].includes(scan.status));assert.ok(JSON.parse(scan.stdout.toString()));await assert.rejects(access(marker),/ENOENT/);
  console.log('C32_REAL_HTTP_RESTART_PASS');
 }finally{if(server)await server.stop();await engine.stop()}
});
test('C32 wildcard socket does not admit non-loopback peers and invalid config fails closed',async t=>{
 const dir=await mkdtemp(join(tmpdir(),'c32-socket-'));t.after(()=>rm(dir,{recursive:true,force:true}));await writeFile(join(dir,'index.html'),'local');
 assert.throws(()=>createWebServer({root:dir,config:{...config,engineEnabled:true},projectId:'test-project'}));
 // The supported launcher never binds wildcard. Test the request-level guard on a real non-loopback address.
 const {networkInterfaces}=await import('node:os');const ip=Object.values(networkInterfaces()).flat().find(x=>x&&x.family==='IPv4'&&!x.internal)?.address;
 assert.ok(ip,'CI requires a real non-loopback interface');
 const s=await start(dir,null,'0.0.0.0');try{const wire=await raw(s.port,'GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:'+s.port+'\r\nConnection: close\r\n\r\n',ip);assert.equal(status(wire),403);assert.match(wire,/invalid_authority/)}finally{await s.stop()}
 console.log('C32_REAL_NON_LOOPBACK_DENIAL_PASS');
});
