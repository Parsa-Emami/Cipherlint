import { test, expect } from '@playwright/test';
test('workspace, local preview, navigation and roadmap filters work', async ({ page }) => {
  const errors: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  const uploads: string[] = [];
  page.on('request', request => { if (request.method() !== 'GET') uploads.push(request.url()); });
  await page.goto('/');
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
  await page.getByLabel('Choose JSON file').setInputFiles({ name: 'example.json', mimeType: 'application/json', buffer: Buffer.from('{"review":"synthetic"}') });
  await expect(page.getByRole('status')).toContainText('example.json');
  await expect(page.getByRole('status')).toContainText('1 top-level fields');
  await page.getByRole('button', { name: 'Clear preview' }).click();
  await expect(page.getByRole('status')).toHaveCount(0);
  await page.getByLabel('Choose JSON file').setInputFiles({ name: 'bad.json', mimeType: 'application/json', buffer: Buffer.from('{') });
  await expect(page.getByRole('alert')).toContainText('valid JSON');
  await page.getByRole('link', { name: 'Roadmap', exact: true }).click();
  await page.getByLabel('Search tasks').fill('C40');
  await expect(page.locator('.tasks > li')).toHaveCount(1);
  await expect(page.locator('.tasks')).toContainText('C40');
  await page.setViewportSize({ width: 375, height: 812 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  expect(uploads).toEqual([]); expect(errors).toEqual([]);
});
test('configuration failure blocks workspace startup', async ({ page }) => {
  await page.route('**/runtime-config.json', route => route.fulfill({ status: 200, contentType: 'application/json', body: '{"engineEnabled":true}' }));
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Workspace unavailable' })).toBeVisible();
  await expect(page.getByLabel('Choose JSON file')).toHaveCount(0);
});

test('C03 browser observes real local runtime without claiming scanner readiness', async ({page}) => {
  await page.goto('/');
  await expect(page.getByTestId('engine-health')).toContainText('Local Rust runtime ready.');
  await expect(page.getByTestId('engine-health')).toContainText('Scanner not available');
  const response = await page.request.get('/api/v1/engine/health');
  expect(response.ok()).toBe(true);
  expect(await response.json()).toMatchObject({protocolVersion:1,runtimeReady:true,scannerReady:false,grammars:['php','python']});
  await page.route('**/api/v1/engine/health', route => route.fulfill({status:503,contentType:'application/json',body:'{"error":"engine_unavailable"}'}));
  await page.reload();
  await expect(page.getByTestId('engine-health')).toContainText('Local runtime unavailable');
});

test('C04 validates actual versioned reports in tab, no uploads, rejects malformed coverage',async({page})=>{
 const uploads:string[]=[];page.on('request',r=>{if(r.method()!=='GET')uploads.push(r.url());});
 await page.goto('/');
 await page.getByLabel('Choose JSON file').setInputFiles('tests/fixtures/cipherlint/C04/result.json');
 await expect(page.getByRole('status')).toContainText('CipherLint v1 result contract valid locally');
 await page.getByLabel('Choose JSON file').setInputFiles('tests/fixtures/cipherlint/C04/invalid.json');
 await expect(page.getByRole('alert')).toContainText('invalid_contract');
 await expect(page.getByRole('status')).toContainText('result.json');
 await expect(page.getByRole('alert')).toContainText('Previous preview retained');
 await page.getByLabel('Choose JSON file').setInputFiles('tests/fixtures/cipherlint/C04/partial.json');
 await expect(page.getByRole('status')).toContainText('Findings are not independently verified');
 expect(uploads).toEqual([]);
});

test('C06 exported real CLI report validates in browser with no upload',async({page})=>{
 const {spawnSync}=await import('node:child_process');
 const {mkdtemp,readFile,rm}=await import('node:fs/promises');
 const {tmpdir}=await import('node:os');
 const {join,resolve}=await import('node:path');
 const dir=await mkdtemp(join(tmpdir(),'c06-browser-'));const store=join(dir,'store');const binary=resolve('target/debug/cipherlint');
 try{
  const report=await readFile('tests/fixtures/cipherlint/C06/report.json');
  const put=spawnSync(binary,['storage','put',store,'op','report'],{input:report,timeout:10000});
  expect(put.status).toBe(0);
  const get=spawnSync(binary,['storage','get',store,'report'],{timeout:10000});expect(get.status).toBe(0);expect(get.stdout.equals(report)).toBe(true);
  const uploads:string[]=[];page.on('request',r=>{if(r.method()!=='GET')uploads.push(r.url());});
  await page.goto('/');await page.getByLabel('Choose JSON file').setInputFiles({name:'exported.json',mimeType:'application/json',buffer:get.stdout});
  await expect(page.getByRole('status')).toContainText('CipherLint v1 result contract valid locally');
  expect(uploads).toEqual([]);
 }finally{await rm(dir,{recursive:true,force:true});}
});

test('C07 actual CLI policy outcome is locally validated and shown without claiming a scan',async({page})=>{
 const {spawnSync}=await import('node:child_process');const {readFile}=await import('node:fs/promises');
 const bytes=await readFile('tests/fixtures/cipherlint/C07/violation.json');
 const p=spawnSync('target/debug/cipherlint',['policy','--report','-'],{input:bytes,timeout:5000});expect(p.status).toBe(1);expect(p.stderr.length).toBe(0);
 const uploads:string[]=[];page.on('request',r=>{if(r.method()!=='GET')uploads.push(r.url());});
 await page.goto('/');await page.getByLabel('Choose JSON file').setInputFiles({name:'policy.json',mimeType:'application/json',buffer:p.stdout});
 await expect(page.getByTestId('policy-outcome')).toContainText('violation · exit 1');
 await expect(page.getByRole('status')).toContainText('no scan was performed');
 const invalid=JSON.parse(p.stdout.toString());invalid.exit_code=0;
 await page.getByLabel('Choose JSON file').setInputFiles({name:'invalid-policy.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(invalid))});
 await expect(page.getByRole('alert')).toContainText('invalid_contract');expect(uploads).toEqual([]);
});

test('C08 imports actual discovery inventory locally without claiming a scan',async({page})=>{
 const {spawnSync}=await import('node:child_process');const {readFile,mkdtemp,mkdir,writeFile,rm}=await import('node:fs/promises');const {tmpdir}=await import('node:os');const {join}=await import('node:path');
 const root=await mkdtemp(join(tmpdir(),'c08-browser-'));try{await mkdir(join(root,'src'));for(const name of ['a.php','z.py'])await writeFile(join(root,'src',name),await readFile('tests/fixtures/cipherlint/C08/'+name));
 const p=spawnSync('target/debug/cipherlint',['discover','--config','-','--root',root],{input:await readFile('tests/fixtures/cipherlint/C08/config.json'),timeout:5000});expect(p.status).toBe(0);
 const uploads:string[]=[];page.on('request',r=>{if(r.method()!=='GET')uploads.push(r.url())});await page.goto('/');await page.getByLabel('Choose JSON file').setInputFiles({name:'inventory.json',mimeType:'application/json',buffer:p.stdout});await expect(page.getByTestId('inventory-outcome')).toContainText('2 source files');await expect(page.getByTestId('inventory-outcome')).toContainText('No scan performed');
 const bad=JSON.parse(p.stdout.toString());bad.files=['../escape.py','src/z.py'];await page.getByLabel('Choose JSON file').setInputFiles({name:'bad-inventory.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(bad))});await expect(page.getByRole('alert')).toContainText('invalid_contract');expect(uploads).toEqual([]);
 }finally{await rm(root,{recursive:true,force:true})}
});

test('C09 actual PHP syntax coverage is visible locally and incomplete cannot look parsed',async({page})=>{
 const {spawnSync}=await import('node:child_process');const {readFile,mkdtemp,mkdir,writeFile,rm}=await import('node:fs/promises');const {tmpdir}=await import('node:os');const {join}=await import('node:path');
 const root=await mkdtemp(join(tmpdir(),'c09-browser-'));try{await mkdir(join(root,'src'));for(const name of ['safe.php','invalid.php','unsupported.php'])await writeFile(join(root,'src',name),await readFile('tests/fixtures/cipherlint/C09/'+name));const p=spawnSync('target/debug/cipherlint',['parse-php','--config','-','--root',root],{input:await readFile('tests/fixtures/cipherlint/C09/config.json'),timeout:10000});expect(p.status).toBe(3);
 const uploads:string[]=[];page.on('request',r=>{if(r.method()!=='GET')uploads.push(r.url())});await page.goto('/');await page.getByLabel('Choose JSON file').setInputFiles({name:'php-syntax.json',mimeType:'application/json',buffer:p.stdout});await expect(page.getByTestId('php-syntax-outcome')).toContainText('incomplete · 1/3 parsed');await expect(page.getByTestId('php-syntax-outcome')).toContainText('1 syntax errors · 1 unsupported');await expect(page.getByTestId('php-syntax-outcome')).toContainText('No security scan performed');
 const bad=JSON.parse(p.stdout.toString());bad.coverage.parsed=3;await page.getByLabel('Choose JSON file').setInputFiles({name:'bad.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(bad))});await expect(page.getByRole('alert')).toContainText('invalid_contract');expect(uploads).toEqual([]);
 }finally{await rm(root,{recursive:true,force:true})}
});

test('C10 actual Python syntax coverage is visible locally and incomplete cannot look parsed',async({page})=>{
 const {spawnSync}=await import('node:child_process');const {readFile,mkdtemp,mkdir,writeFile,rm}=await import('node:fs/promises');const {tmpdir}=await import('node:os');const {join}=await import('node:path');
 const root=await mkdtemp(join(tmpdir(),'c10-browser-'));try{await mkdir(join(root,'src'));for(const name of ['safe.py','invalid.py','unsupported.py'])await writeFile(join(root,'src',name),await readFile('tests/fixtures/cipherlint/C10/'+name));const p=spawnSync('target/debug/cipherlint',['parse-python','--config','-','--root',root],{input:await readFile('tests/fixtures/cipherlint/C10/config.json'),timeout:10000});expect(p.status).toBe(3);
 const uploads:string[]=[];page.on('request',r=>{if(r.method()!=='GET')uploads.push(r.url())});await page.goto('/');await page.getByLabel('Choose JSON file').setInputFiles({name:'python-syntax.json',mimeType:'application/json',buffer:p.stdout});await expect(page.getByTestId('python-syntax-outcome')).toContainText('incomplete · 1/3 parsed');await expect(page.getByTestId('python-syntax-outcome')).toContainText('1 syntax errors · 1 unsupported');await expect(page.getByTestId('python-syntax-outcome')).toContainText('No security scan performed');
 const bad=JSON.parse(p.stdout.toString());bad.coverage.parsed=3;await page.getByLabel('Choose JSON file').setInputFiles({name:'bad.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(bad))});await expect(page.getByRole('alert')).toContainText('invalid_contract');expect(uploads).toEqual([]);
 }finally{await rm(root,{recursive:true,force:true})}
});

test('C11 actual mixed-language CryptoIR imports without upload or scanner claim',async({page})=>{
 const {spawnSync}=await import('node:child_process');const {readFile,mkdtemp,mkdir,writeFile,rm}=await import('node:fs/promises');const {tmpdir}=await import('node:os');const {join}=await import('node:path');
 const root=await mkdtemp(join(tmpdir(),'c11-browser-'));try{await mkdir(join(root,'src'));for(const name of ['crypto.php','crypto.py','invalid.py'])await writeFile(join(root,'src',name),await readFile('tests/fixtures/cipherlint/C11/'+name));
 const p=spawnSync('target/debug/cipherlint',['crypto-ir','--config','-','--root',root],{input:await readFile('tests/fixtures/cipherlint/C11/config.json'),timeout:10000});expect(p.status).toBe(3);
 const uploads:string[]=[];page.on('request',r=>{if(r.method()!=='GET')uploads.push(r.url())});await page.goto('/');await page.getByLabel('Choose JSON file').setInputFiles({name:'crypto-ir.json',mimeType:'application/json',buffer:p.stdout});await expect(page.getByTestId('crypto-ir-outcome')).toContainText('incomplete · 2/3 parsed · 10 candidate facts');await expect(page.getByTestId('crypto-ir-outcome')).toContainText('no security scan performed');
 const bad=JSON.parse(p.stdout.toString());bad.coverage.fact_count=0;await page.getByLabel('Choose JSON file').setInputFiles({name:'bad.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(bad))});await expect(page.getByRole('alert')).toContainText('invalid_contract');expect(uploads).toEqual([]);
 }finally{await rm(root,{recursive:true,force:true})}
});

test('C12 actual data-flow outcome distinguishes unknown origins and incomplete syntax locally',async({page})=>{
 const {spawnSync}=await import('node:child_process');const {readFile,mkdtemp,mkdir,writeFile,rm}=await import('node:fs/promises');const {tmpdir}=await import('node:os');const {join}=await import('node:path');
 const root=await mkdtemp(join(tmpdir(),'c12-browser-'));try{await mkdir(join(root,'src'));for(const name of ['flow.php','flow.py','invalid.py'])await writeFile(join(root,'src',name),await readFile('tests/fixtures/cipherlint/C12/'+name));await writeFile(join(root,'src/unknown.py'),'AESGCM(unknown_key)\n');
 const p=spawnSync('target/debug/cipherlint',['data-flow','--config','-','--root',root],{input:await readFile('tests/fixtures/cipherlint/C12/config.json'),timeout:10000});expect(p.status).toBe(3);
 const uploads:string[]=[];page.on('request',r=>{if(r.method()!=='GET')uploads.push(r.url())});await page.goto('/');await page.getByLabel('Choose JSON file').setInputFiles({name:'data-flow.json',mimeType:'application/json',buffer:p.stdout});await expect(page.getByTestId('data-flow-outcome')).toContainText('incomplete · 3/4 parsed · 9 candidate facts · 1 unknown origins');await expect(page.getByTestId('data-flow-outcome')).toContainText('no security scan performed');
 const bad=JSON.parse(p.stdout.toString());bad.coverage.unknown_origins=0;await page.getByLabel('Choose JSON file').setInputFiles({name:'bad.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(bad))});await expect(page.getByRole('alert')).toContainText('invalid_contract');expect(uploads).toEqual([]);
 }finally{await rm(root,{recursive:true,force:true})}
});

test('C13 actual rule evaluation imports locally and rejects altered matches',async({page})=>{
 const {spawnSync}=await import('node:child_process');const {readFile,mkdtemp,mkdir,writeFile,rm}=await import('node:fs/promises');const {tmpdir}=await import('node:os');const {join}=await import('node:path');
 const root=await mkdtemp(join(tmpdir(),'c13-browser-'));try{await mkdir(join(root,'src'));for(const n of ['flow.php','flow.py'])await writeFile(join(root,'src',n),await readFile('tests/fixtures/cipherlint/C13/'+n));
 const pack=spawnSync('target/debug/cipherlint',['compile-rules','--pack','builtin'],{timeout:10000});expect(pack.status).toBe(0);const cfg=JSON.parse(await readFile('tests/fixtures/cipherlint/C13/config.json','utf8'));cfg.rule_pack_digest=JSON.parse(pack.stdout.toString()).digest;
 const p=spawnSync('target/debug/cipherlint',['evaluate-rules','--config','-','--root',root],{input:JSON.stringify(cfg),timeout:10000});expect(p.status).toBe(0);
 const uploads:string[]=[];page.on('request',r=>{if(r.method()!=='GET')uploads.push(r.url())});await page.goto('/');await page.getByLabel('Choose JSON file').setInputFiles({name:'rules.json',mimeType:'application/json',buffer:p.stdout});await expect(page.getByTestId('rule-outcome')).toContainText('evaluated · 3 rules · 6 candidate matches');await expect(page.getByTestId('rule-outcome')).toContainText('no security scan performed');
 const bad=JSON.parse(p.stdout.toString());bad.matches.pop();await page.getByLabel('Choose JSON file').setInputFiles({name:'bad.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(bad))});await expect(page.getByRole('alert')).toContainText('invalid_contract');expect(uploads).toEqual([]);
 }finally{await rm(root,{recursive:true,force:true})}
});

test('C14 actual weak randomness findings and remediation import locally',async({page})=>{
 const {spawnSync}=await import('node:child_process');const {readFile,mkdtemp,mkdir,writeFile,rm}=await import('node:fs/promises');const {tmpdir}=await import('node:os');const {join}=await import('node:path');
 const root=await mkdtemp(join(tmpdir(),'c14-browser-'));try{await mkdir(join(root,'src'));for(const n of ['unsafe.php','unsafe.py','ambiguous.py'])await writeFile(join(root,'src',n),await readFile('tests/fixtures/cipherlint/C14/'+n));
 const pack=spawnSync('target/debug/cipherlint',['compile-rules','--pack','randomness'],{timeout:10000});expect(pack.status).toBe(0);const cfg=JSON.parse(await readFile('tests/fixtures/cipherlint/C14/config.json','utf8'));cfg.rule_pack_digest=JSON.parse(pack.stdout.toString()).digest;
 const p=spawnSync('target/debug/cipherlint',['check-randomness','--config','-','--root',root],{input:JSON.stringify(cfg),timeout:10000});expect(p.status).toBe(3);
 const uploads:string[]=[];page.on('request',r=>{if(r.method()!=='GET')uploads.push(r.url())});await page.goto('/');await page.getByLabel('Choose JSON file').setInputFiles({name:'rng.json',mimeType:'application/json',buffer:p.stdout});await expect(page.getByTestId('randomness-outcome')).toContainText('incomplete · 3/3 parsed · 2 findings · 1 unknown keys');await expect(page.getByTestId('randomness-outcome')).toContainText('random_bytes');await expect(page.getByTestId('randomness-outcome')).toContainText('secrets.token_bytes');
 const bad=JSON.parse(p.stdout.toString());bad.findings.pop();await page.getByLabel('Choose JSON file').setInputFiles({name:'bad.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(bad))});await expect(page.getByRole('alert')).toContainText('invalid_contract');expect(uploads).toEqual([]);
 }finally{await rm(root,{recursive:true,force:true})}
});

test('C15 actual key and nonce findings import locally with redacted remediation',async({page})=>{
 const {spawnSync}=await import('node:child_process');const {readFile,mkdtemp,mkdir,writeFile,rm}=await import('node:fs/promises');const {tmpdir}=await import('node:os');const {join}=await import('node:path');
 const root=await mkdtemp(join(tmpdir(),'c15-browser-'));try{await mkdir(join(root,'src'));for(const n of ['unsafe.php','unsafe.py','ambiguous.py','dynamic.php'])await writeFile(join(root,'src',n),await readFile('tests/fixtures/cipherlint/C15/'+n));
 const pack=spawnSync('target/debug/cipherlint',['compile-rules','--pack','key-nonce'],{timeout:10000});expect(pack.status).toBe(0);const cfg=JSON.parse(await readFile('tests/fixtures/cipherlint/C15/config.json','utf8'));cfg.rule_pack_digest=JSON.parse(pack.stdout.toString()).digest;
 const p=spawnSync('target/debug/cipherlint',['check-key-nonce','--config','-','--root',root],{input:JSON.stringify(cfg),timeout:10000});expect(p.status).toBe(3);
 const uploads:string[]=[];page.on('request',r=>{if(r.method()!=='GET')uploads.push(r.url())});await page.goto('/');await page.getByLabel('Choose JSON file').setInputFiles({name:'keys.json',mimeType:'application/json',buffer:p.stdout});await expect(page.getByTestId('key-nonce-outcome')).toContainText('incomplete · 4/4 parsed · 7 findings · 2 unknown origins · 1 unresolved AEAD calls');await expect(page.getByTestId('key-nonce-outcome')).toContainText('reused-aead-nonce');await expect(page.getByTestId('key-nonce-outcome')).not.toContainText('synthetic-secret');
 const bad=JSON.parse(p.stdout.toString());bad.files.find((f:{path:string})=>f.path.endsWith('unsafe.php')).findings.pop();await page.getByLabel('Choose JSON file').setInputFiles({name:'bad.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(bad))});await expect(page.getByRole('alert')).toContainText('invalid_contract');expect(uploads).toEqual([]);
 }finally{await rm(root,{recursive:true,force:true})}
});

test('C16 actual hash KDF findings import locally and reject altered matches',async({page})=>{
 const {spawnSync}=await import('node:child_process');const {readFile,mkdtemp,mkdir,writeFile,rm}=await import('node:fs/promises');const {tmpdir}=await import('node:os');const {join}=await import('node:path');
 const root=await mkdtemp(join(tmpdir(),'c16-browser-'));try{await mkdir(join(root,'src'));for(const n of ['unsafe.php','unsafe.py','safe.php','safe.py'])await writeFile(join(root,'src',n),await readFile('tests/fixtures/cipherlint/C16/'+n));
 const pack=spawnSync('target/debug/cipherlint',['hash-kdf-digest'],{timeout:10000});expect(pack.status).toBe(0);const cfg=JSON.parse(await readFile('tests/fixtures/cipherlint/C16/config.json','utf8'));cfg.rule_pack_digest=pack.stdout.toString().trim();
 const p=spawnSync('target/debug/cipherlint',['check-hash-kdf','--config','-','--root',root],{input:JSON.stringify(cfg),timeout:10000});expect(p.status).toBe(0);
 const uploads:string[]=[];page.on('request',r=>{if(r.method()!=='GET')uploads.push(r.url())});await page.goto('/');await page.getByLabel('Choose JSON file').setInputFiles({name:'hash.json',mimeType:'application/json',buffer:p.stdout});await expect(page.getByTestId('hash-kdf-outcome')).toContainText('evaluated · 4/4 parsed · 4 findings · 0 unresolved contexts');await expect(page.getByTestId('hash-kdf-outcome')).toContainText('password-low-work-pbkdf2');
 const bad=JSON.parse(p.stdout.toString());bad.files.find((f:{path:string})=>f.path.endsWith('unsafe.php')).findings.pop();await page.getByLabel('Choose JSON file').setInputFiles({name:'bad.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(bad))});await expect(page.getByRole('alert')).toContainText('invalid_contract');expect(uploads).toEqual([]);
 }finally{await rm(root,{recursive:true,force:true})}
});

test('C17 actual TLS findings and explicit suppression import locally',async({page})=>{
 const {spawnSync}=await import('node:child_process');const {readFile,mkdtemp,mkdir,writeFile,rm}=await import('node:fs/promises');const {tmpdir}=await import('node:os');const {join}=await import('node:path');
 const root=await mkdtemp(join(tmpdir(),'c17-browser-'));try{
 await mkdir(join(root,'src','tests'),{recursive:true});for(const n of ['unsafe.php','unsafe.py','safe.php','safe.py','suppressed.py'])await writeFile(join(root,'src',n==='suppressed.py'?'tests':'',n),await readFile('tests/fixtures/cipherlint/C17/'+n));
 const pack=spawnSync('target/debug/cipherlint',['tls-digest'],{timeout:10000});expect(pack.status).toBe(0);const cfg=JSON.parse(await readFile('tests/fixtures/cipherlint/C17/config.json','utf8'));cfg.rule_pack_digest=pack.stdout.toString().trim();
 const p=spawnSync('target/debug/cipherlint',['check-tls','--config','-','--root',root],{input:JSON.stringify(cfg),timeout:10000});expect(p.status).toBe(0);
 const uploads:string[]=[];page.on('request',r=>{if(r.method()!=='GET')uploads.push(r.url())});await page.goto('/');await page.getByLabel('Choose JSON file').setInputFiles({name:'tls.json',mimeType:'application/json',buffer:p.stdout});
 await expect(page.getByTestId('tls-verification-outcome')).toContainText('evaluated · 5/5 parsed · 4 active · 1 suppressed test findings · 0 unresolved');await expect(page.getByTestId('tls-verification-outcome')).toContainText('Enable certificate and hostname verification');await expect(page.getByTestId('tls-verification-outcome')).toContainText('imported evidence is not authenticated');
 const bad=JSON.parse(p.stdout.toString());bad.files.find((f:{path:string})=>f.path.endsWith('unsafe.php')).findings[0].disposition='suppressed_test';await page.getByLabel('Choose JSON file').setInputFiles({name:'bad.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(bad))});await expect(page.getByRole('alert')).toContainText('invalid_contract');expect(uploads).toEqual([]);
 }finally{await rm(root,{recursive:true,force:true})}
});

test('C18 actual stable identities and explainable matched facts import locally',async({page})=>{
 const {spawnSync}=await import('node:child_process');const {readFile,mkdtemp,mkdir,writeFile,rm}=await import('node:fs/promises');const {tmpdir}=await import('node:os');const {join}=await import('node:path');
 const root=await mkdtemp(join(tmpdir(),'c18-browser-'));try{
 await mkdir(join(root,'src'));for(const n of ['unsafe.php','unsafe.py','weak.py'])await writeFile(join(root,'src',n),await readFile('tests/fixtures/cipherlint/C18/'+n));
 const pack=spawnSync('target/debug/cipherlint',['findings-digest'],{timeout:10000});expect(pack.status).toBe(0);const cfg=JSON.parse(await readFile('tests/fixtures/cipherlint/C18/config.json','utf8'));cfg.rule_pack_digest=pack.stdout.toString().trim();
 const p=spawnSync('target/debug/cipherlint',['check-findings','--config','-','--root',root],{input:JSON.stringify(cfg),timeout:20000});expect([0,3]).toContain(p.status);
 const uploads:string[]=[];page.on('request',r=>{if(r.method()!=='GET')uploads.push(r.url())});await page.goto('/');await page.getByLabel('Choose JSON file').setInputFiles({name:'findings.json',mimeType:'application/json',buffer:p.stdout});
 const panel=page.getByTestId('stable-findings-outcome');await expect(panel).toContainText('Stable findings:');await panel.locator('summary').first().click();await expect(panel).toContainText('Matched facts:');await expect(panel).toContainText('Limitation:');await expect(panel).toContainText('cl1-');await expect(panel).toContainText('imported evidence is not authenticated');
 const bad=JSON.parse(p.stdout.toString());bad.findings[0].id='cl1-'+'0'.repeat(64);await page.getByLabel('Choose JSON file').setInputFiles({name:'bad.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(bad))});await expect(page.getByRole('alert')).toContainText('invalid_contract');expect(uploads).toEqual([]);
 }finally{await rm(root,{recursive:true,force:true})}
});

test('C19 browser downloads local JSON and equivalent SARIF without sending reports',async({page})=>{
 const {spawnSync}=await import('node:child_process');const {readFile,mkdtemp,mkdir,writeFile,rm}=await import('node:fs/promises');const {tmpdir}=await import('node:os');const {join}=await import('node:path');
 const root=await mkdtemp(join(tmpdir(),'c19-browser-'));try{
 await mkdir(join(root,'src'));for(const n of ['unsafe.php','unsafe.py','weak.py'])await writeFile(join(root,'src',n),await readFile('tests/fixtures/cipherlint/C19/'+n));
 const pack=spawnSync('target/debug/cipherlint',['findings-digest'],{timeout:10000});expect(pack.status).toBe(0);const cfg=JSON.parse(await readFile('tests/fixtures/cipherlint/C19/config.json','utf8'));cfg.rule_pack_digest=pack.stdout.toString().trim();
 const args=['check-findings','--config','-','--root',root],opts={input:JSON.stringify(cfg),timeout:20000};
 const p=spawnSync('target/debug/cipherlint',args,opts),s=spawnSync('target/debug/cipherlint',[...args,'--format','sarif'],opts);expect([0,3]).toContain(p.status);expect(s.status).toBe(p.status);
 const uploads:string[]=[];page.on('request',r=>{if(r.method()!=='GET')uploads.push(r.url())});await page.goto('/');await page.getByLabel('Choose JSON file').setInputFiles({name:'findings.json',mimeType:'application/json',buffer:p.stdout});
 await expect(page.getByTestId('stable-findings-outcome')).toBeVisible();
 const [jsonDownload]=await Promise.all([page.waitForEvent('download'),page.getByRole('button',{name:'Download JSON',exact:true}).click()]);expect(jsonDownload.suggestedFilename()).toBe('cipherlint.json');expect(await readFile((await jsonDownload.path())!)).toEqual(p.stdout);
 const [sarifDownload]=await Promise.all([page.waitForEvent('download'),page.getByRole('button',{name:'Download SARIF 2.1.0'}).click()]);expect(sarifDownload.suggestedFilename()).toBe('cipherlint.sarif');const actual=JSON.parse(await readFile((await sarifDownload.path())!,'utf8'));const expected=JSON.parse(s.stdout.toString());delete expected.runs[0].tool.driver.version;expect(actual).toEqual(expected);expect(uploads).toEqual([]);
 }finally{await rm(root,{recursive:true,force:true})}
});

test('C20 historical baseline shows rationale and rejects inconsistent suppression locally',async({page})=>{
 const {spawnSync}=await import('node:child_process');const {readFile,mkdtemp,mkdir,writeFile,rm}=await import('node:fs/promises');const {tmpdir}=await import('node:os');const {join}=await import('node:path');
 const root=await mkdtemp(join(tmpdir(),'c20-browser-'));try{
 await mkdir(join(root,'src'));await writeFile(join(root,'src','unsafe.py'),await readFile('tests/fixtures/cipherlint/C20/unsafe.py'));
 const pack=spawnSync('target/debug/cipherlint',['findings-digest'],{timeout:10000});expect(pack.status).toBe(0);const config=JSON.parse(await readFile('tests/fixtures/cipherlint/C20/config.json','utf8'));config.rule_pack_digest=pack.stdout.toString().trim();
 const args=['check-findings','--config','-','--root',root,'--baseline'];const input={schema_version:'1',config,key:'ab'.repeat(32),entries:[] as object[]};
 const first=spawnSync('target/debug/cipherlint',args,{input:JSON.stringify(input),timeout:20000});expect(first.status).toBe(0);const v=JSON.parse(first.stdout.toString()),f=v.report.findings[0];
 input.entries=[{finding_id:f.id,pack_digest:f.pack_digest,content_mac:v.baseline.decisions[0].content_mac,rationale:'Reviewed temporary exception',expires_at:v.baseline.evaluated_at+3600}];
 const p=spawnSync('target/debug/cipherlint',args,{input:JSON.stringify(input),timeout:20000});expect(p.status).toBe(0);
 const uploads:string[]=[];page.on('request',r=>{if(r.method()!=='GET')uploads.push(r.url())});await page.goto('/');await page.getByLabel('Choose JSON file').setInputFiles({name:'baseline.json',mimeType:'application/json',buffer:p.stdout});
 const panel=page.getByTestId('baseline-outcome');await expect(panel).toContainText('0 active · 1 suppressed');await panel.locator('summary').first().click();await expect(panel).toContainText('Reviewed temporary exception');await expect(panel).toContainText('Historical evaluation');
 const bad=JSON.parse(p.stdout.toString());bad.baseline.active_count=1;await page.getByLabel('Choose JSON file').setInputFiles({name:'bad.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(bad))});await expect(page.getByRole('alert')).toContainText('invalid_contract');expect(uploads).toEqual([]);
 }finally{await rm(root,{recursive:true,force:true})}
});

test('C21 actual generated budget outcome and failed import preserve previous preview',async({page})=>{
 const {spawnSync}=await import('node:child_process');const {readFile,mkdtemp,mkdir,writeFile,rm}=await import('node:fs/promises');const {tmpdir}=await import('node:os');const {join}=await import('node:path');
 const root=await mkdtemp(join(tmpdir(),'c21-browser-'));try{
 await mkdir(join(root,'src'));const file=join(root,'src','safe.py');const config=JSON.parse(await readFile('tests/fixtures/cipherlint/C21/config.json','utf8'));const args=['parse-python','--config','-','--root',root];
 await writeFile(file,(await readFile('tests/fixtures/cipherlint/C21/generated-line.py','utf8')).repeat(25000));
 const generated=spawnSync('target/debug/cipherlint',args,{input:JSON.stringify(config),timeout:20000});expect(generated.status).toBe(3);
 const uploads:string[]=[];page.on('request',r=>{if(r.method()!=='GET')uploads.push(r.url())});await page.goto('/');await page.getByLabel('Choose JSON file').setInputFiles({name:'generated.json',mimeType:'application/json',buffer:generated.stdout});
 const panel=page.getByTestId('python-syntax-outcome');await expect(panel).toContainText('incomplete');await expect(panel).toContainText('1 resource limits');
 await writeFile(file,await readFile('tests/fixtures/cipherlint/C21/safe.py'));const good=spawnSync('target/debug/cipherlint',args,{input:JSON.stringify(config),timeout:20000});expect(good.status).toBe(0);
 await page.getByLabel('Choose JSON file').setInputFiles({name:'accepted.json',mimeType:'application/json',buffer:good.stdout});await expect(panel).toContainText('parsed · 1/1 parsed');
 await writeFile(file,Buffer.alloc(config.limits.max_file_bytes+1,32));const failed=spawnSync('target/debug/cipherlint',args,{input:JSON.stringify(config),timeout:20000});expect(failed.status).toBe(3);
 await page.getByLabel('Choose JSON file').setInputFiles({name:'failed.json',mimeType:'application/json',buffer:failed.stdout});await expect(page.getByRole('alert')).toContainText('Analysis incomplete: file_size_limit');await expect(page.getByRole('alert')).toContainText('Previous preview retained');await expect(page.getByRole('heading',{name:'accepted.json'})).toBeVisible();expect(uploads).toEqual([]);
 }finally{await rm(root,{recursive:true,force:true})}
});

test('C24 actual quality report recomputes metrics and keeps imports local',async({page})=>{
 const {spawnSync}=await import('node:child_process');const {resolve}=await import('node:path');
 const p=spawnSync('/usr/bin/python3',['-I','-B','benchmarks/evaluate.py','--binary',resolve('target/debug/cipherlint')],{timeout:120000,maxBuffer:1048576});expect(p.status).toBe(0);
 const r=JSON.parse(p.stdout.toString());await page.goto('/');await expect(page.getByTestId('engine-health')).toContainText('Local Rust runtime ready.');
 const requests:string[]=[];page.on('request',q=>{if(q.method()!=='GET'||new URL(q.url()).pathname!=='/api/v1/engine/health')requests.push(q.url())});
 await page.getByLabel('Choose JSON file').setInputFiles({name:'quality.json',mimeType:'application/json',buffer:p.stdout});
 const panel=page.getByTestId('quality-outcome');await expect(panel).toContainText('28 cases');await expect(panel).toContainText('not independent or representative field accuracy');
 await panel.getByLabel('Benchmark language').selectOption('python');await expect(panel).toContainText('14 cases');await panel.getByLabel('Benchmark split').selectOption('development');
 const total=r.groups.find((g:{split:string;language:string;rule:string})=>g.split==='development'&&g.language==='python'&&g.rule==='all');await expect(panel.getByRole('row',{name:/Micro total/})).toContainText((total.f1_bp/100).toFixed(2)+'%');
 r.groups[0].tp++;await page.getByLabel('Choose JSON file').setInputFiles({name:'bad-quality.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(r))});await expect(page.getByRole('alert')).toContainText('invalid_contract');await expect(page.getByRole('alert')).toContainText('Previous preview retained');expect(requests).toEqual([]);
});

test('C25 actual alias finding and ambiguous import retain explicit coverage and safe preview',async({page})=>{
 const {spawnSync}=await import('node:child_process');const {readFile,mkdtemp,mkdir,writeFile,rm}=await import('node:fs/promises');const {tmpdir}=await import('node:os');const {join}=await import('node:path');
 const root=await mkdtemp(join(tmpdir(),'c25-browser-'));try{
 await mkdir(join(root,'src'));const config=JSON.parse(await readFile('tests/fixtures/cipherlint/C18/config.json','utf8'));const pack=spawnSync('target/debug/cipherlint',['findings-digest']);expect(pack.status).toBe(0);config.rule_pack_digest=pack.stdout.toString().trim();const args=['check-findings','--config','-','--root',root];
 const run=async(name:string)=>{await writeFile(join(root,'src','case.py'),await readFile('tests/fixtures/cipherlint/C25/'+name));return spawnSync('target/debug/cipherlint',args,{input:JSON.stringify(config),timeout:10000})};
 await page.goto('/');await expect(page.getByTestId('engine-health')).toContainText('Local Rust runtime ready.');const requests:string[]=[];page.on('request',r=>{if(r.method()!=='GET'||new URL(r.url()).pathname!=='/api/v1/engine/health')requests.push(r.url())});
 const choose=async(name:string,buffer:Buffer)=>page.getByLabel('Choose JSON file').setInputFiles({name,mimeType:'application/json',buffer});
 const a=await run('tls-alias.py');expect(a.status).toBe(0);await choose('alias.json',a.stdout);const panel=page.getByTestId('stable-findings-outcome');await expect(panel).toContainText('tls-verification-disabled');
 const b=await run('tls-alias-shadow.py');expect(b.status).toBe(3);await choose('ambiguous.json',b.stdout);await expect(panel).toContainText('Incomplete or unverified coverage');await expect(panel).toContainText('0 findings');
 await choose('bad.json',Buffer.from('{"schema_version":"1","schema_version":"1"}'));await expect(page.getByRole('alert')).toContainText('Previous preview retained');await expect(page.getByRole('heading',{name:'ambiguous.json'})).toBeVisible();expect(requests).toEqual([]);
 }finally{await rm(root,{recursive:true,force:true})}
});
