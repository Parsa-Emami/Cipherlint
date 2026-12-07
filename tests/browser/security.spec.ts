// SPDX-License-Identifier: Apache-2.0
import {test,expect} from '@playwright/test';
import {readFile,mkdtemp,mkdir,writeFile,rm} from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
test('C27 actual local import renders inert markup and rejects forged typed reports',async({page})=>{
 const root=await mkdtemp(join(tmpdir(),'c27-browser-'));try{
 await mkdir(join(root,'src'));await writeFile(join(root,'src','case.py'),await readFile('tests/fixtures/cipherlint/C27/unsafe.py'));
 const cfg=JSON.parse(await readFile('tests/fixtures/cipherlint/C18/config.json','utf8'));
 const pack=spawnSync('target/debug/cipherlint',['findings-digest']);expect(pack.status).toBe(0);cfg.rule_pack_digest=pack.stdout.toString().trim();
 const actual=spawnSync('target/debug/cipherlint',['check-findings','--config','-','--root',root],{input:JSON.stringify(cfg),timeout:10000});expect(actual.status).toBe(0);
 await page.goto('/');await expect(page.getByTestId('engine-health')).toContainText('Local Rust runtime ready.');
 const requests:string[]=[];page.on('request',r=>{if(r.method()!=='GET'||new URL(r.url()).pathname!=='/api/v1/engine/health')requests.push(r.url())});
 const choose=(name:string,buffer:Buffer)=>page.getByLabel('Choose JSON file').setInputFiles({name,mimeType:'application/json',buffer});
 await choose('<img src=x onerror=window.c27Executed=true>.json',await readFile('tests/fixtures/cipherlint/C27/markup.json'));
 await expect(page.getByText('JSON structure checked. Not a validated CipherLint domain contract.')).toBeVisible();
 await expect(page.getByText('<img src=x onerror="window.c27Executed=true">',{exact:true})).toBeVisible();
 expect(await page.evaluate(()=>Object.hasOwn(window,'c27Executed'))).toBe(false);
 await choose('accepted.json',actual.stdout);const panel=page.getByTestId('stable-findings-outcome');await expect(panel).toContainText('tls-verification-disabled');
 const forged=JSON.parse(actual.stdout.toString());forged.findings[0].id='cl1-'+'0'.repeat(64);
 const bad=[Buffer.from(JSON.stringify(forged)),Buffer.from('{"schema_version":"1","schema_version":"1"}'),Buffer.from('{"__proto__":{"polluted":true}}'),Buffer.alloc(1048577,32)];
 for(const b of bad){await choose('rejected.json',b);await expect(page.getByRole('alert')).toContainText('Previous preview retained');await expect(page.getByRole('heading',{name:'accepted.json'})).toBeVisible();}
 expect(await page.evaluate(()=>({polluted:Object.hasOwn(Object.prototype,'polluted'),executed:Object.hasOwn(window,'c27Executed'),local:localStorage.length,session:sessionStorage.length}))).toEqual({polluted:false,executed:false,local:0,session:0});
 expect(requests).toEqual([]);
 }finally{await rm(root,{recursive:true,force:true})}
});
test('C27 browser local HTTP rejects cross-origin requests and mutation routes',async({page,request})=>{
 const response=await page.goto('/');expect(response?.headers()['content-security-policy']).toContain("frame-ancestors 'none'");
 for(const headers of [{Origin:'https://outside.invalid'},{'Sec-Fetch-Site':'cross-site'},{'X-Forwarded-Host':'127.0.0.1:4173'}]){
  const r=await request.get('/api/v1/engine/health',{headers});expect(r.status()).toBe(403);expect(await r.text()).not.toContain('runtimeReady');
 }
 expect((await request.post('/api/v1/storage',{data:{object:'synthetic'}})).status()).toBe(405);
 expect((await request.get('/api/v1/providers')).status()).toBe(503);
});
