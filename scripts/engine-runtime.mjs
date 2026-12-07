import { spawn } from 'node:child_process';
import { randomBytes, createHash } from 'node:crypto';
import { createConnection } from 'node:net';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readFile, access } from 'node:fs/promises';
import { constants } from 'node:fs';
export const root = fileURLToPath(new URL('../', import.meta.url));
export const binary = resolve(root, 'target/debug/cipherlint');
export const marker = resolve(root, 'dist/local-runtime.json');
export function validateEngineHealth(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== 'engineVersion,grammars,protocolVersion,runtimeReady,scannerReady,status'
    || value.protocolVersion !== 1 || value.status !== 'ready' || value.runtimeReady !== true
    || value.scannerReady !== false || typeof value.engineVersion !== 'string' || !/^\d+\.\d+\.\d+$/.test(value.engineVersion)
    || JSON.stringify(value.grammars) !== '["php","python"]') throw Error('Invalid engine health response');
  return value;
}
export const binaryDigest=async()=>createHash('sha256').update(await readFile(binary)).digest('hex');
export async function requireSetup() {
  if (process.platform !== 'linux' || process.arch !== 'x64') throw Error('Supported runtime: Linux x86_64.');
  try {
    const state = JSON.parse(await readFile(marker,'utf8'));
    if (state.schemaVersion !== 1 || state.engine !== 'cipherlint' || state.version !== '0.1.0') throw Error('Invalid setup marker');
    await access(binary, constants.X_OK);
    if(state.binarySha256!==await binaryDigest())throw Error('Prepared binary changed');
    await access(resolve(root,'dist/web/index.html'));
  } catch { throw Error('Local setup incomplete; run npm run setup.'); }
}
export function probeEngine(port, token) {
  return new Promise((ok, fail) => {
    const socket = createConnection({host:'127.0.0.1',port});
    let bytes = Buffer.alloc(0), done = false;
    const finish = (error, value) => {
      if (done) return; done = true; clearTimeout(deadline); socket.destroy();
      if (error) fail(error); else ok(value);
    };
    const deadline = setTimeout(()=>finish(Error('Engine health deadline')),1500);
    socket.once('connect',()=>socket.write('HEALTH '+token+'\n'));
    socket.on('data',chunk=>{
      bytes=Buffer.concat([bytes,chunk]);
      if(bytes.length>2048) return finish(Error('Engine health exceeds limit'));
      if(bytes.includes(10)) {
        try { finish(null,validateEngineHealth(JSON.parse(bytes.toString('utf8').trim()))); }
        catch(e){finish(e);}
      }
    });
    socket.once('error',()=>finish(Error('Engine unavailable')));
    socket.once('end',()=>finish(Error('Engine closed without health response')));
  });
}
export function launchEngine() {
  const token = randomBytes(32).toString('hex');
  const child = spawn(binary,['serve'],{cwd:root,stdio:['pipe','pipe','inherit'],env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8',LC_ALL:'C.UTF-8',CIPHERLINT_RUNTIME_TOKEN:token}});
  child.stdin.on('error',()=>{});
  let closed = false, exitInfo;
  const exited = new Promise(resolveExit=>{
    child.once('error',()=>{ closed=true; exitInfo={code:1,signal:null}; resolveExit(exitInfo); });
    child.once('exit',(code,signal)=>{closed=true;exitInfo={code,signal};resolveExit(exitInfo);});
  });
  const ready = new Promise((accept,reject)=>{
    let data='',settled=false;
    const finish=(error,port)=>{if(settled)return;settled=true;clearTimeout(timer);if(error)reject(error);else accept(port);};
    const timer=setTimeout(()=>finish(Error('Engine startup deadline')),5000);
    child.stdout.on('data',chunk=>{
      if(settled)return;
      data+=chunk.toString();
      if(data.length>256)return finish(Error('Invalid engine startup output'));
      if(!data.includes('\n'))return;
      const m=/^ENGINE_PORT=(\d{1,5})\n$/.exec(data);
      if(!m||+m[1]<1||+m[1]>65535)return finish(Error('Invalid engine startup output'));
      finish(null,+m[1]);
    });
    exited.then(()=>finish(Error('Engine exited during startup')));
  });
  async function stop() {
    if(closed)return exitInfo;
    child.stdin.end();
    const timer=setTimeout(()=>{if(!closed)child.kill('SIGKILL');},2500);
    try{return await exited;}finally{clearTimeout(timer);}
  }
  return {child,ready,exited,stop,health:async()=>probeEngine(await ready,token)};
}
