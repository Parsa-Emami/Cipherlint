// SPDX-License-Identifier: Apache-2.0
// Redirect exact fixture bytes through a private regular stdin file. A CLI
// that rejects before reading must not race Node's pipe writer (EPIPE).
// Dedicated stalled-input/interruption tests still exercise real pipes.
import {spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,openSync,closeSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
export function invokeWithInput(binary,args,input,timeout=10000){
 const dir=mkdtempSync(join(tmpdir(),'cipherlint-test-stdin-'));let fd;
 try{
  const path=join(dir,'input');writeFileSync(path,input??Buffer.alloc(0),{mode:0o600});fd=openSync(path,'r');
  return spawnSync(binary,args,{stdio:[fd,'pipe','pipe'],timeout});
 }finally{if(fd!==undefined)closeSync(fd);rmSync(dir,{recursive:true,force:true});}
}
