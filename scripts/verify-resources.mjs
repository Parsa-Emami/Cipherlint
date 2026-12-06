import {readFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('../',import.meta.url));
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const ver=x=>typeof x==='string'&&/^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$/.test(x);
const sri=x=>typeof x==='string'&&/^sha512-[A-Za-z0-9+/]{86}==$/.test(x);
const url=(v,h)=>{try{const u=new URL(v);return u.protocol==='https:'&&u.hostname===h&&!u.username&&!u.password;}catch{return false;}};
const req=(ok,msg)=>{if(!ok)throw Error(msg);};
export function validateLock(l,s){
 const lic=x=>typeof x==='string'&&x.trim()&&x.replace(/\b(?:OR|AND)\b|[()]/g,' ').split(/\s+/).filter(Boolean).every(y=>s.licenses.includes(y));
 req(l?.schema_version===1&&l.project==='CipherLint'&&l.platform===s.platform&&s.platform==='x86_64-unknown-linux-gnu','Unsupported platform');
 req(l.rust?.version===s.rust&&ver(l.rust.version)&&hex(l.rust.sha256)&&url(l.rust.manifest,'static.rust-lang.org')&&lic(l.rust.license),'Rust pin/source/license');
 for(const n of ['rustc','cargo','rust-std']){const c=l.rust.components?.[n];req(c&&(n==='cargo'?/^\d+\.\d+\.\d+ \([0-9a-f]+ \d{4}-\d{2}-\d{2}\)$/.test(c.version):c.version.startsWith(s.rust+' '))&&hex(c.sha256)&&url(c.url,'static.rust-lang.org')&&c.url.endsWith('/'+n+'-'+s.rust+'-'+s.platform+'.tar.xz')&&lic(c.license),'Component pin: '+n);}
 req(l.node?.version===s.node&&ver(l.node.version)&&hex(l.node.sha256)&&url(l.node.source,'nodejs.org')&&url(l.node.archive,'nodejs.org')&&lic(l.node.license),'Node pin/source/license');
 req(l.npm?.version===s.npm&&ver(l.npm.version)&&sri(l.npm.integrity)&&url(l.npm.source,'registry.npmjs.org')&&url(l.npm.archive,'registry.npmjs.org')&&lic(l.npm.license),'npm pin/source/license');
 req(hex(l.cargo_lock_sha256)&&hex(l.npm_lock_sha256),'Missing lock checksum');
 req(Array.isArray(l.crates)&&l.crates.length&&Array.isArray(l.npm_packages)&&l.npm_packages.length,'Missing dependency inventory');
 const ids=new Set();for(const c of l.crates){const id=c.name+'@'+c.version;req(/^[A-Za-z0-9_-]+$/.test(c.name)&&ver(c.version)&&hex(c.sha256)&&url(c.source,'index.crates.io')&&url(c.archive,'static.crates.io')&&lic(c.license)&&!ids.has(id),'Invalid crate pin/source/license '+id);ids.add(id);}
 for(const [n,v] of Object.entries(s.crates))req(ids.has(n+'@'+v),'Missing grammar '+n);
 const paths=new Set();for(const n of l.npm_packages){req(n.path.startsWith('node_modules/')&&!n.path.split('/').includes('..')&&ver(n.version)&&sri(n.integrity)&&url(n.source,'registry.npmjs.org')&&lic(n.license)&&!paths.has(n.path),'npm pin/source/license '+n.path);paths.add(n.path);}
 req(l.fixture_license==='Apache-2.0'&&JSON.stringify(l.fixtures)===JSON.stringify(s.fixtures)&&Object.values(l.fixtures).every(hex),'Fixture digest/license');
 req(l.rules===s.rules&&l.optional===s.optional&&l.source_build?.includes('--locked --offline')&&l.redistribution?.length,'Unsupported provider or missing offline build');
 return true;
}
export async function verifyResources(repository=root){
 const read=async p=>JSON.parse(await readFile(resolve(repository,p),'utf8'));
 const [l,s,npm]=await Promise.all([read('docs/engineering/toolchain-lock.json'),read('docs/engineering/toolchain-selection.json'),read('package-lock.json')]);validateLock(l,s);
 for(const [p,d] of [['tools/c02-probe/Cargo.lock',l.cargo_lock_sha256],['package-lock.json',l.npm_lock_sha256],...Object.entries(l.fixtures).map(([n,h])=>['tests/fixtures/cipherlint/C01/'+n,h])])req(createHash('sha256').update(await readFile(resolve(repository,p))).digest('hex')===d,'Checksum mismatch '+p);
 const inventory=Object.entries(npm.packages).filter(([k])=>k).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([path,v])=>({path,version:v.version,integrity:v.integrity,source:v.resolved,license:v.license}));
 req(JSON.stringify(inventory)===JSON.stringify(l.npm_packages),'npm inventory mismatch');
 return {scope:'C02 metadata verification only',crates:l.crates.length,npm_packages:l.npm_packages.length};
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){try{console.log(JSON.stringify(await verifyResources()));}catch(e){console.error('RESOURCE LOCK FAILED: '+e.message);process.exitCode=1;}}
