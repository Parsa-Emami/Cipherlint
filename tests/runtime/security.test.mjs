// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {createConnection} from 'node:net';
import {request} from 'node:http';
import {once} from 'node:events';
import {mkdtemp,mkdir,writeFile,readFile,readdir,rm,symlink,access} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {binary,launchEngine} from '../../scripts/engine-runtime.mjs';
import {createWebServer} from '../../scripts/serve-web.mjs';
const fixture=(p,n)=>readFile('tests/fixtures/cipherlint/'+p+'/'+n);
function http(port,path,headers={},method='GET'){return new Promise((ok,fail)=>{const q=request({host:'127.0.0.1',port,path,method,headers,timeout:3000},r=>{let body='';r.on('data',b=>body+=b);r.on('end',()=>ok({status:r.statusCode,body,headers:r.headers}));});q.on('error',fail);q.on('timeout',()=>q.destroy(Error('deadline')));q.end();});}
function raw(port,line){return new Promise((ok,fail)=>{const s=createConnection({host:'127.0.0.1',port});let body='';s.setTimeout(2500,()=>s.destroy(Error('deadline')));s.on('connect',()=>s.end(line));s.on('data',b=>body+=b);s.on('end',()=>ok(body));s.on('error',e=>{if(e.code==='ECONNRESET'&&body==='')ok('');else fail(e);});});}
test('C27 actual HTTP authority and engine health credential boundaries',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'c27-http-'));let server,engine;
 try{
 await mkdir(join(dir,'assets'));await writeFile(join(dir,'index.html'),'LOCAL');await writeFile(join(dir,'private.txt'),'PRIVATE_SENTINEL');
 await symlink(join(dir,'private.txt'),join(dir,'assets','inside.txt'));await symlink('/etc/passwd',join(dir,'assets','outside.txt'));
 engine=launchEngine();const enginePort=await engine.ready;
 server=createWebServer({root:dir,config:{projectId:'test-project',apiBasePath:'/api',engineEnabled:false,maxPreviewBytes:1048576},projectId:'test-project',engineHealth:()=>engine.health()});
 server.listen(0,'127.0.0.1');await once(server,'listening');const port=server.address().port;
 const path='/api/v1/engine/health',host='127.0.0.1:'+port;
 assert.equal((await http(port,path)).status,200);
 for(const headers of [{Host:'attacker.invalid'},{Host:'127.0.0.1:'+ (port===65535?65534:port+1)},{Origin:'https://outside.invalid'},{'Sec-Fetch-Site':'cross-site'},{'Sec-Fetch-Site':'same-site'},{Forwarded:'for=127.0.0.1'},{'X-Forwarded-Host':host},{'X-Forwarded-For':'127.0.0.1'},{'X-Original-URL':path}]){
  const r=await http(port,path,headers);assert.equal(r.status,403,JSON.stringify(headers));assert.ok(!r.body.includes('runtimeReady'));
 }
 assert.equal((await http(port,path,{Origin:'http://'+host,'Sec-Fetch-Site':'same-origin'})).status,200);
 for(const method of ['POST','PUT','PATCH','DELETE','OPTIONS'])assert.equal((await http(port,'/api/v1/scan',{},method)).status,405);
 for(const endpoint of ['/api/v1/scan','/api/v1/storage','/api/v1/providers','/api/v1/export'])assert.equal((await http(port,endpoint)).status,503);
 for(const endpoint of ['/assets/%2e%2e/private.txt','/assets/%5cprivate.txt','/assets/%00','/assets/outside.txt','/private.txt']){
  const r=await http(port,endpoint);assert.ok(r.status>=400);assert.ok(!r.body.includes('PRIVATE_SENTINEL'));
 }
 for(const line of ['HEALTH\n','HEALTH '+'0'.repeat(64)+'\n','SCAN '+'0'.repeat(64)+'\n','HEALTH '+'x'.repeat(1000)+'\n'])assert.equal(await raw(enginePort,line),'');
 assert.equal((await engine.health()).runtimeReady,true);
 const absent=spawnSync(binary,['serve'],{env:{PATH:'/usr/bin:/bin'},timeout:3000});assert.equal(absent.status,2);assert.equal(absent.stdout.length,0);
 const token='ab'.repeat(32),old=spawn(binary,['serve'],{env:{PATH:'/usr/bin:/bin',CIPHERLINT_RUNTIME_TOKEN:token},stdio:['pipe','pipe','pipe']});
 try{const [data]=await once(old.stdout,'data');const p=Number(data.toString().match(/ENGINE_PORT=(\d+)/)[1]);assert.equal(JSON.parse(await raw(p,'HEALTH '+token+'\n')).runtimeReady,true);old.stdin.end();assert.equal((await once(old,'exit'))[0],0);
 assert.equal(await raw(enginePort,'HEALTH '+token+'\n'),'');}finally{if(old.exitCode===null)old.kill('SIGKILL');}
 console.log('C27_HTTP_ENGINE_BOUNDARY_PASS');
 }finally{if(server){server.closeAllConnections();await new Promise(r=>server.close(r));}if(engine)await engine.stop();await rm(dir,{recursive:true,force:true});}
});
test('C27 actual CLI read admission path rules and source execution denial',async()=>{
 const root=await mkdtemp(join(tmpdir(),'c27-cli-'));try{
 const empty=join(root,'empty');await mkdir(empty,{mode:0o700});
 const call=(args,input)=>{const p=spawnSync(binary,args,{input,timeout:15000,env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'}});assert.ifError(p.error);return p;};
 const report=await fixture('C05','report.json'),store=join(root,'store');
 assert.equal(call(['storage','get',empty,'missing']).status,2);assert.deepEqual(await readdir(empty),[]);
 assert.equal(call(['storage','put',store,'op','accepted'],report).status,0);const before=await readFile(join(store,'manifest.json'));
 for(const object of ['missing','../accepted','/accepted']){const p=call(['storage','get',store,object]);assert.equal(p.status,2);assert.equal(p.stdout.length,0);}
 assert.equal(call(['storage','put',store,'op','other'],report).status,2);
 const alias=join(root,'alias');await symlink(store,alias);assert.equal(call(['storage','get',alias,'accepted']).status,2);
 const target=join(root,'target');await mkdir(join(target,'src'),{recursive:true});
 const file=join(target,'src','case.py'),marker=join(root,'executed');
 await writeFile(file,(await fixture('C27','unsafe.py')).toString()+'open('+JSON.stringify(marker)+', "w").write("unsafe")\n');
 const cfg=JSON.parse(await fixture('C18','config.json'));cfg.rule_pack_digest=call(['findings-digest']).stdout.toString().trim();
 const args=['check-findings','--config','-','--root',target],wire=Buffer.from(JSON.stringify(cfg));
 const valid=call(args,wire);assert.ok([0,3].includes(valid.status));assert.equal(JSON.parse(valid.stdout).findings[0].rule_id,'tls-verification-disabled');await assert.rejects(access(marker));
 for(const change of [{targets:['../store']},{targets:[store]},{rule_pack_digest:'0'.repeat(64)}]){const p=call(args,Buffer.from(JSON.stringify({...cfg,...change})));assert.equal(p.status,2);}
 await symlink(file,join(target,'src/link.py'));assert.equal(JSON.parse(call(args,wire).stdout).code,'unsafe_source_path');
 assert.deepEqual(await readFile(join(store,'manifest.json')),before);assert.deepEqual(call(['storage','get',store,'accepted']).stdout,report);
 console.log('C27_CLI_BOUNDARY_PASS');
 }finally{await rm(root,{recursive:true,force:true})}
});
