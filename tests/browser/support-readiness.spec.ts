// SPDX-License-Identifier: Apache-2.0
import {test,expect,type Page,type Locator} from '@playwright/test';
import {readFile} from 'node:fs/promises';
import {spawn,type ChildProcess} from 'node:child_process';
import {once} from 'node:events';
async function key(page:Page,loc:Locator){for(let i=0;i<100;i++){if(await loc.evaluate(e=>document.activeElement===e))return;await page.keyboard.press('Tab')}throw Error('unreachable keyboard target')}
async function choose(page:Page,name:string,wire:string){await page.getByLabel('Choose JSON file').setInputFiles({name,mimeType:'application/json',buffer:Buffer.from(wire)})}
test('C34 actual standalone engine outage and inert imported HTML keyboard table at 360',async({page})=>{
 test.setTimeout(45000);await page.setViewportSize({width:360,height:900});
 const expected=JSON.parse(await readFile('tests/fixtures/cipherlint/C34/expected.json','utf8')),report=JSON.parse(await readFile('tests/fixtures/cipherlint/C05/report.json','utf8'));
 report.findings[0].explanation=expected.sentinel;
 const child:ChildProcess=spawn(process.execPath,['scripts/serve-web.mjs','--port','0'],{stdio:['ignore','pipe','pipe']});
 const exit=once(child,'exit');try{
 const port=await new Promise<number>((ok,fail)=>{let s='';const timer=setTimeout(()=>fail(Error('startup deadline')),10000);child.once('error',fail);child.once('exit',()=>fail(Error('startup exited')));child.stdout!.on('data',b=>{s+=b;if(s.includes('\n')){clearTimeout(timer);try{const v=JSON.parse(s.split('\n')[0]);if(!Number.isInteger(v.port)||v.port<1)throw Error('invalid port');ok(v.port)}catch(e){fail(e)}}})});
 const base='http://127.0.0.1:'+port,requests:string[]=[];page.on('request',r=>{if(r.method()!=='GET'||new URL(r.url()).origin!==base||r.url().includes('/source/'))requests.push(r.url())});
 await page.goto(base);await expect(page.getByTestId('engine-health')).toContainText('Local runtime unavailable');await expect(page.getByText('No report selected.')).toBeVisible();
 await page.getByRole('button',{name:'Check readiness'}).click();const diagnostics=page.getByTestId('readiness-outcome');await expect(diagnostics).toContainText('Not fully ready');await expect(diagnostics).toContainText('engine: not ready');await expect(diagnostics).toContainText('Run npm run doctor, then restart the local runtime.');await expect(diagnostics).toContainText('providers: not ready');
 await choose(page,'sentinel.json',JSON.stringify(report));const panel=page.getByTestId('report-findings-outcome');await expect(panel).toContainText('Imported evidence is not authenticated');
 const toggle=panel.getByRole('button',{name:'Finding table'});await key(page,toggle);await page.keyboard.press('Enter');const table=panel.getByRole('table');await expect(table).toContainText(expected.sentinel);await expect(table.locator('img,script')).toHaveCount(0);expect(await page.evaluate(()=>Boolean((window as unknown as {__c34Executed?:boolean}).__c34Executed))).toBe(false);
 for(const [name,wire] of [['empty.json',''],['invalid.json','{']]){await choose(page,name,wire);await expect(page.getByRole('alert').filter({hasText:'Previous preview retained'})).toBeVisible();await expect(table).toContainText(expected.sentinel)}
 await page.evaluate(()=>{const original=File.prototype.arrayBuffer;File.prototype.arrayBuffer=async function(){if(this.name==='interrupted.json')await new Promise(r=>setTimeout(r,800));return original.call(this)}});
 await choose(page,'interrupted.json',JSON.stringify(report));const cancel=page.getByRole('button',{name:'Cancel import'});await key(page,cancel);await page.keyboard.press('Enter');await expect(page.getByRole('alert').filter({hasText:'Import cancelled'})).toBeVisible();await expect(table).toBeVisible();await expect(page.getByLabel('Choose JSON file')).toBeFocused();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);expect(requests).toEqual([]);
 console.log('C34_REAL_ENGINE_UNAVAILABLE_INERT_TABLE_PASS');
 }finally{if(child.exitCode===null&&child.signalCode===null){child.kill('SIGTERM');const timer=setTimeout(()=>child.kill('SIGKILL'),5000);try{await exit}finally{clearTimeout(timer)}}}
});
