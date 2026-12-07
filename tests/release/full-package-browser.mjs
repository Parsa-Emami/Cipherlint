// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {readFile} from 'node:fs/promises';
import {chromium} from 'playwright';
const [root,report]=process.argv.slice(2);assert.ok(root&&report);
const child=spawn(process.execPath,['scripts/start-local.mjs','--port','0'],{cwd:root,stdio:['ignore','pipe','pipe']});
const exited=once(child,'exit');let browser;
try{
 const state=await new Promise((ok,fail)=>{let s='';const t=setTimeout(()=>fail(Error('startup deadline')),15000);child.once('exit',()=>{clearTimeout(t);fail(Error('startup failed'))});child.once('error',e=>{clearTimeout(t);fail(e)});child.stdout.on('data',b=>{s+=b;if(s.includes('\n')){clearTimeout(t);try{ok(JSON.parse(s.split('\n')[0]))}catch(e){fail(e)}}});});
 assert.equal(state.runtimeReady,true);assert.equal(state.host,'127.0.0.1');const base='http://127.0.0.1:'+state.port;
 assert.equal((await fetch(base+'/readyz')).status,200);assert.equal((await fetch(base+'/api/v1/scan')).status,503);
 browser=await chromium.launch({headless:true});const page=await browser.newPage();const requests=[];
 page.on('request',r=>{if(r.method()!=='GET'||(!r.url().startsWith(base+'/')&&!r.url().startsWith('blob:')))requests.push(r.url())});
 await page.goto(base);await page.getByLabel('Choose JSON file').setInputFiles({name:'accepted.json',mimeType:'application/json',buffer:await readFile(report)});
 const panel=page.getByTestId('report-findings-outcome');await panel.waitFor({state:'visible'});assert.match(await panel.innerText(),/weak-rng-key-generation|tls-verification-disabled/);
 assert.deepEqual(requests,[]);console.log('C31_PACKAGED_BROWSER_PASS');
}finally{if(browser)await browser.close();if(child.exitCode===null&&child.signalCode===null){child.kill('SIGTERM');const timer=setTimeout(()=>child.kill('SIGKILL'),5000);try{await exited}finally{clearTimeout(timer)}}}
