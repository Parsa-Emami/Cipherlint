// SPDX-License-Identifier: Apache-2.0
// Parse only complete bounded lines from the actual local supervisor process.
import { StringDecoder } from 'node:string_decoder';
export function awaitLocalStartup(child,{timeoutMs=15000,maxBytes=8192}={}){
  return new Promise((resolve,reject)=>{
    let settled=false,buffer='',bytes=0;
    const decoder=new StringDecoder('utf8');
    const finish=(error,value)=>{
      if(settled)return;
      settled=true;clearTimeout(timer);
      child.stdout.removeListener('data',onData);
      child.removeListener('error',onError);child.removeListener('exit',onExit);
      if(error)reject(error);else resolve(value);
    };
    const onError=()=>finish(Error('startup_process_error'));
    const onExit=()=>finish(Error('startup_process_exited'));
    const onData=chunk=>{
      bytes+=Buffer.byteLength(chunk);
      if(bytes>maxBytes)return finish(Error('startup_output_limit'));
      buffer+=decoder.write(Buffer.isBuffer(chunk)?chunk:Buffer.from(chunk));
      let idx;
      while((idx=buffer.indexOf('\n'))!==-1){
        const line=buffer.slice(0,idx).trim();buffer=buffer.slice(idx+1);
        if(!line.startsWith('{'))continue;
        try{
          const state=JSON.parse(line);
          if(state.service!=='cipherlint-local'||state.host!=='127.0.0.1'||!Number.isInteger(state.port)||state.port<1||state.port>65535||state.runtimeReady!==true||state.scannerReady!==false||!Number.isInteger(state.enginePid)||state.enginePid<1||!Number.isInteger(state.enginePort)||state.enginePort<1||state.enginePort>65535)throw Error();
          return finish(null,state);
        }catch{return finish(Error('invalid_startup_record'));}
      }
    };
    const timer=setTimeout(()=>finish(Error('startup_deadline')),timeoutMs);
    child.once('error',onError);child.once('exit',onExit);child.stdout.on('data',onData);
    if(child.exitCode!==null&&child.exitCode!==undefined||child.signalCode!=null)onExit();
  });
}
