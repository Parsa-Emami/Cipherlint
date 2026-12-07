// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once,EventEmitter} from 'node:events';
import {PassThrough} from 'node:stream';
import {readFile} from 'node:fs/promises';
import {awaitLocalStartup} from '../../scripts/clone-startup.mjs';
const f=JSON.parse(await readFile(new URL('../fixtures/cipherlint/C37/expected.json',import.meta.url),'utf8'));
const record=JSON.stringify(f.startup);
const input=()=>Object.assign(new EventEmitter(),{stdout:new PassThrough(),exitCode:null,signalCode:null});
test('C37 startup accepts only complete line, even with npm chatter and split JSON',async()=>{
 const c=input(),ready=awaitLocalStartup(c);let resolved=false;ready.then(()=>resolved=true);
 c.stdout.write('> npm start\n'+record.slice(0,23));
 await new Promise(r=>setImmediate(r));assert.equal(resolved,false);
 c.stdout.write(record.slice(23));await new Promise(r=>setImmediate(r));assert.equal(resolved,false);
 c.stdout.write('\n');assert.deepEqual(await ready,f.startup);
 assert.equal(c.stdout.listenerCount('data'),0);
});
test('C37 malformed record, wrong host/readiness, output bounds, exit and deadline fail closed',async()=>{
 for(const wire of ['{bad}\n',JSON.stringify({...f.startup,host:'0.0.0.0'})+'\n',JSON.stringify({...f.startup,scannerReady:true})+'\n']){
  const c=input(),p=awaitLocalStartup(c);c.stdout.write(wire);await assert.rejects(p,/invalid_startup_record/);
 }
 const over=input(),p=awaitLocalStartup(over,{maxBytes:16});over.stdout.write('x'.repeat(17));await assert.rejects(p,/startup_output_limit/);
 const exited=input(),q=awaitLocalStartup(exited);exited.emit('exit',1,null);await assert.rejects(q,/startup_process_exited/);
 const stalled=input();await assert.rejects(awaitLocalStartup(stalled,{timeoutMs:20}),/startup_deadline/);
});
test('C37 actual child process emits fragmented startup record',async()=>{
 const child=spawn(process.execPath,['-e','const s=process.argv[1];process.stdout.write("> startup\\n"+s.slice(0,25));setTimeout(()=>process.stdout.write(s.slice(25)+"\\n"),40)',record],{stdio:['ignore','pipe','ignore']});
 const exited=once(child,'exit');
 try{assert.deepEqual(await awaitLocalStartup(child),f.startup);assert.deepEqual(await exited,[0,null]);}
 finally{if(child.exitCode===null&&child.signalCode===null)child.kill('SIGKILL');}
 console.log('C37_FRAGMENTED_STARTUP_REGRESSION_PASS');
});
