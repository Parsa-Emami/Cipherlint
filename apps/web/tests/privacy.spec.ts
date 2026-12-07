// SPDX-License-Identifier: Apache-2.0
import {test,expect,type Page} from '@playwright/test';
import {spawnSync} from 'node:child_process';
import {readFile,mkdtemp,mkdir,writeFile,rm,symlink,access} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
const fixtures='tests/fixtures/cipherlint/C22/';
async function open(page:Page){
 await page.goto('/');await expect(page.getByTestId('engine-health')).toContainText('Local Rust runtime ready.');
 const requests:string[]=[];
 page.on('request',r=>{
  const u=new URL(r.url());
  if(r.method()!=='GET'||u.origin!=='http://127.0.0.1:4173'||u.pathname!=='/api/v1/engine/health'||u.search)requests.push(r.method()+' '+r.url());
 });
 return requests;
}
async function choose(page:Page,name:string,wire:Buffer|string){await page.getByLabel('Choose JSON file').setInputFiles({name,mimeType:'application/json',buffer:Buffer.from(wire)});}
test('C22 actual findings stay local including GET requests, filters and complete export',async({page})=>{
 const root=await mkdtemp(join(tmpdir(),'c22-viewer-'));try{
  await mkdir(join(root,'src'));
  for(const n of ['unsafe.php','unsafe.py','weak.py'])await writeFile(join(root,'src',n),await readFile(fixtures+n));
  const marker=join(root,'executed');await writeFile(join(root,'src','marker.py'),'open('+JSON.stringify(marker)+', "w").write("unsafe")\n');
  const config=JSON.parse(await readFile(fixtures+'config.json','utf8')),pack=spawnSync('target/debug/cipherlint',['findings-digest'],{timeout:10000});expect(pack.status).toBe(0);config.rule_pack_digest=pack.stdout.toString().trim();
  const args=['check-findings','--config','-','--root',root],opts={input:JSON.stringify(config),timeout:20000};
  const result=spawnSync('target/debug/cipherlint',args,opts);expect([0,3]).toContain(result.status);await expect(access(marker)).rejects.toThrow();
  const report=JSON.parse(result.stdout.toString());expect(report.findings.length).toBeGreaterThan(1);
  const requests=await open(page);await choose(page,'actual.json',result.stdout);
  const panel=page.getByTestId('stable-findings-outcome');await expect(panel).toContainText('Stable findings:');await expect(panel.getByTestId('finding-count')).toHaveText('Showing '+report.findings.length+' of '+report.findings.length+' findings');
  const selected=report.findings[0];await panel.getByLabel('Search findings').fill(selected.id);await expect(panel.getByTestId('finding-count')).toHaveText('Showing 1 of '+report.findings.length+' findings');
  await panel.locator('.finding-row summary').click();await expect(panel).toContainText('Matched facts:');await expect(panel).toContainText(selected.remediation);await expect(panel).toContainText(selected.id);
  await panel.getByLabel('Severity',{exact:true}).selectOption('low');await expect(panel).toContainText('No findings match these filters.');
  await panel.getByRole('button',{name:'Reset filters'}).click();await panel.getByLabel('Language',{exact:true}).selectOption(selected.language);await panel.getByLabel('Rule',{exact:true}).selectOption(selected.rule_id);
  const n=report.findings.filter((f:{language:string;rule_id:string})=>f.language===selected.language&&f.rule_id===selected.rule_id).length;await expect(panel.getByTestId('finding-count')).toHaveText('Showing '+n+' of '+report.findings.length+' findings');
  const [download]=await Promise.all([page.waitForEvent('download'),panel.getByRole('button',{name:'Download JSON',exact:true}).click()]);expect(await readFile((await download.path())!)).toEqual(result.stdout);
  await page.setViewportSize({width:375,height:812});expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  await symlink(marker,join(root,'src','link.py'));const unsafe=spawnSync('target/debug/cipherlint',args,opts);expect(unsafe.status).toBe(3);expect(JSON.parse(unsafe.stdout.toString()).code).toBe('unsafe_source_path');
  await choose(page,'unsafe.json',unsafe.stdout);await expect(page.getByRole('alert')).toContainText('Previous preview retained');await expect(page.getByRole('heading',{name:'actual.json'})).toBeVisible();
  expect(requests).toEqual([]);expect(await page.evaluate(()=>({local:Object.keys(localStorage),session:Object.keys(sessionStorage)}))).toEqual({local:[],session:[]});
 }finally{await rm(root,{recursive:true,force:true})}
});
test('C22 rejects invalid imports, escapes report text, paginates and preserves accepted report',async({page})=>{
 const requests=await open(page);const report=JSON.parse(await readFile(fixtures+'result.json','utf8'));const expected=JSON.parse(await readFile(fixtures+'expected.json','utf8'));const payload='<img src="/source/private.py" onerror="window.__c22Executed=true">';
 report.findings=Array.from({length:expected.generated_result_rows},(_,i)=>({...report.findings[0],finding_id:i.toString(16).padStart(64,'0'),path:'src/f'+String(i).padStart(2,'0')+'.py',severity:i===29?'critical':'high',explanation:payload}));
 await choose(page,'accepted.json',JSON.stringify(report));const panel=page.getByTestId('report-findings-outcome');await expect(panel.locator('.finding-row')).toHaveCount(expected.page_size);
 await panel.locator('.finding-row summary').first().click();await expect(panel).toContainText(payload);await expect(panel.locator('img')).toHaveCount(0);expect(await page.evaluate(()=>Boolean((window as unknown as {__c22Executed?:boolean}).__c22Executed))).toBe(false);
 await panel.getByRole('button',{name:'Next findings'}).click();await expect(panel.locator('.finding-row')).toHaveCount(5);await panel.getByRole('button',{name:'Previous findings'}).click();await expect(panel.locator('.finding-row')).toHaveCount(25);
 for(const [name,wire] of [
  ['broken.json','{'],['version.json',JSON.stringify({...report,schema_version:'2'})],
  ['large.json',' '.repeat(1048577)],['traversal.json',JSON.stringify({...report,findings:[{...report.findings[0],path:'../secret.py'}]})],
  ['absolute.json',JSON.stringify({...report,findings:[{...report.findings[0],path:'/etc/passwd'}]})],
  ['duplicate.json',JSON.stringify(report).replace('"schema_version":"1"','"schema_version":"1","schema_version":"1"')]
 ] as [string,string][]){await choose(page,name,wire);await expect(page.getByRole('alert')).toContainText('Previous preview retained');await expect(page.getByRole('heading',{name:'accepted.json'})).toBeVisible();}
 await choose(page,'partial.json',await readFile(fixtures+'partial.json'));await expect(panel).toContainText('Incomplete or unverified coverage');
 expect(requests).toEqual([]);
});
test('C22 cancelled and superseded local imports cannot replace newer accepted data',async({page})=>{
 const requests=await open(page),valid=await readFile(fixtures+'result.json','utf8');
 await choose(page,'first.json',valid);await expect(page.getByRole('heading',{name:'first.json'})).toBeVisible();
 // Delay only file reading; use real native File bytes and production validation.
 await page.evaluate(()=>{const original=File.prototype.arrayBuffer;File.prototype.arrayBuffer=async function(){if(this.name.startsWith('slow'))await new Promise(r=>setTimeout(r,700));return original.call(this);};});
 await choose(page,'slow-cancel.json',valid);await page.getByRole('button',{name:'Cancel import'}).click();await expect(page.getByRole('alert')).toContainText('Import cancelled');
 await choose(page,'slow-stale.json',valid);await choose(page,'latest.json',valid);await expect(page.getByRole('heading',{name:'latest.json'})).toBeVisible();
 await expect(page.getByRole('button',{name:'Cancel import'})).toHaveCount(0);await page.waitForTimeout(850);
 await expect(page.getByRole('heading',{name:'latest.json'})).toBeVisible();await expect(page.getByRole('heading',{name:/slow-/})).toHaveCount(0);
 await page.getByRole('button',{name:'Clear preview'}).click();await expect(page.getByRole('status')).toHaveCount(0);expect(requests).toEqual([]);
});
