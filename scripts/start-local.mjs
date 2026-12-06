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
  if(args.length===0)return 4173;
  if(args.length!==2||args[0]!=='--port'||!/^\d+$/.test(args[1])||+args[1]<1||+args[1]>65535)throw Error('Usage: npm start -- [--port 1..65535]');
  return +args[1];
}
async function closeWeb(){
  if(!web)return;
  await new Promise(resolveClose=>{web.close(()=>resolveClose());web.closeAllConnections();});
}
try{
  const port=options(process.argv.slice(2));
  await requireSetup();
  if(shutdownRequested)throw Error('Startup cancelled');
  engine=launchEngine();
  engine.exited.then(()=>{if(!shutdownRequested){console.error('Local engine exited unexpectedly');end(true);}});
  const health=await Promise.race([engine.health(),stop.then(()=>{throw Error('Startup cancelled');})]);
  const config=JSON.parse(await readFile(resolve(root,'ops/web/runtime-config.json'),'utf8'));
  web=createWebServer({root:resolve(root,'dist/web'),config,projectId:config.projectId,engineHealth:()=>engine.health()});
  await new Promise((accept,reject)=>{web.once('error',reject);web.listen(port,'127.0.0.1',()=>{web.removeListener('error',reject);accept();});});
  web.on('error',()=>{console.error('Local web server failed');end(true);});
  if(shutdownRequested)throw Error('Startup cancelled');
  console.log(JSON.stringify({service:'cipherlint-local',host:'127.0.0.1',port,enginePid:engine.child.pid,enginePort:await engine.ready,runtimeReady:health.runtimeReady,scannerReady:false}));
  await stop;
}catch(e){if(!shutdownRequested||failure){console.error(e.message);failure=true;}}
finally{
  shutdownRequested=true;
  await closeWeb();
  if(engine){const result=await engine.stop();if(result?.signal==='SIGKILL'&&!failure){console.error('Engine required forced termination');failure=true;}}
  process.exitCode=failure?1:0;
}
