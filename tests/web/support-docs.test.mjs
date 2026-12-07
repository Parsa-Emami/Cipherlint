// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile,access} from 'node:fs/promises';
import {resolve,dirname} from 'node:path';
const docs=['README.md','OPEN_SOURCE.md','CONTRIBUTING.md','SECURITY.md','SUPPORT.md','docs/release/USER_GUIDE.md','docs/engineering/CLONE_TO_RUN.md'];
test('C34 user-facing documentation has resolvable relative links and honest local scope',async()=>{
 for(const file of docs){
  const s=await readFile(file,'utf8');
  for(const [,url] of s.matchAll(/\[[^\]\n]+\]\(([^)\s]+)\)/g)){if(/^(https?:|mailto:|#)/.test(url))continue;await access(resolve(dirname(file),url.split('#')[0]));}
 }
 const security=await readFile('SECURITY.md','utf8'),guide=await readFile('docs/release/USER_GUIDE.md','utf8');
 assert.match(security,/security\/advisories\/new/);assert.match(security,/do not post vulnerability details/i);assert.match(guide,/C34-WALKTHROUGH-BEGIN/);assert.match(guide,/C34-WALKTHROUGH-END/);
 assert.match(guide,/No source execution/i);assert.match(guide,/not authenticated/i);assert.match(guide,/C35/);
});
