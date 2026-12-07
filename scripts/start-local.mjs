import { readFile } from 'node:fs/promises';
import { createWebServer } from './serve-web.mjs';
import { launchEngine, requireSetup, root } from './engine-runtime.mjs';
import { resolve } from 'node:path';
let engine, web, shutdownRequested=false, failure=false;
let requestStop;
const stop = new Promise(resolveStop=>{requestStop=resolveStop;});
function end(failed=false) { failure ||= failed; shutdownRequested=true; requestStop(); }
for(const signal of ['SIGINT','SIGTERM'])process.once(signal,()=>end());
function options(args){
  const out={port:4173,storeRoot:undefined};const seen=new Set();
  for(let i=0;i<args.length;i+=2){const k=args[i],v=args[i+1];if(seen.has(k)||!v)throw Error('invalid_arguments');seen.add(k);
   if(k==='--port'&&/^\d+$/.test(v)&&+v>=0&&+v<=65535)out.port=+v;
   else if(k==='--store'&&v.startsWith('/')&&resolve(v)===v)out.storeRoot=v;
   else throw Error('Usage: npm start -- [--port 0..65535 (0 selects a free port)] [--store ABSOLUTE_ROOT]');
  }return out;
}
async function closeWeb(){
  if(!web)return;
  await new Promise(resolveClose=>{web.close(()=>resolveClose());web.closeAllConnections();});
}
try{
  const {port,storeRoot}=options(process.argv.slice(2));
  await requireSetup();
  if(shutdownRequested)throw Error('Startup cancelled');
  engine=launchEngine();
  engine.exited.then(()=>{if(!shutdownRequested){console.error('Local engine exited unexpectedly');end(true);}});
  const health=await Promise.race([engine.health(),stop.then(()=>{throw Error('Startup cancelled');})]);
  const config=JSON.parse(await readFile(resolve(root,'ops/web/runtime-config.json'),'utf8'));
  web=createWebServer({root:resolve(root,'dist/web'),config,projectId:config.projectId,engineHealth:()=>engine.health(),storeRoot});
  await new Promise((accept,reject)=>{web.once('error',reject);web.listen(port,'127.0.0.1',()=>{web.removeListener('error',reject);accept();});});
  web.on('error',()=>{console.error('Local web server failed');end(true);});
  if(shutdownRequested)throw Error('Startup cancelled');
  console.log(JSON.stringify({service:'cipherlint-local',host:'127.0.0.1',port:web.address().port,enginePid:engine.child.pid,enginePort:await engine.ready,runtimeReady:health.runtimeReady,scannerReady:false}));
  await stop;
}catch(e){if(!shutdownRequested||failure){console.error(e.code==='EADDRINUSE'?'EADDRINUSE':e.message==='Local setup incomplete; run npm run setup.'?'Local setup incomplete; run npm run setup.':'Local startup failed; run npm run doctor.');failure=true;}}
finally{
  shutdownRequested=true;
  await closeWeb();
  if(engine){const result=await engine.stop();if(result?.signal==='SIGKILL'&&!failure){console.error('Engine required forced termination');failure=true;}}
  process.exitCode=failure?1:0;
}
