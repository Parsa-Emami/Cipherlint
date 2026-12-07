// SPDX-License-Identifier: Apache-2.0
import {execFileSync} from 'node:child_process';
import {gzipSync} from 'node:zlib';
import {writeFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('../',import.meta.url));
if(process.argv.length!==3)throw Error('Usage: node scripts/package-source.mjs ABSOLUTE_OUTPUT');
const git=(args)=>execFileSync('git',args,{cwd:root,maxBuffer:64*1024*1024});
if(git(['status','--porcelain','--untracked-files=normal']).length)throw Error('dirty_source');
const commit=git(['rev-parse','HEAD']).toString().trim();
const tar=git(['archive','--format=tar','--prefix=CipherLint/','HEAD']);
if(git(['rev-parse','HEAD']).toString().trim()!==commit)throw Error('source_changed');
writeFileSync(resolve(process.argv[2]),gzipSync(tar,{level:9}),{flag:'wx',mode:0o600});
