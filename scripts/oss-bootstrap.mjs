import { spawnSync } from 'node:child_process';
import { readFile, access, mkdir, rm, writeFile, rename } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { resolve, dirname } from 'node:path';
import { binary, marker, requireSetup, binaryDigest } from './engine-runtime.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));
export const supportedNode=version=>{const [major,minor]=version.replace(/^v/,'').split('.').map(Number);return major===24&&minor>=19;};
export function setup(args=[],run=spawnSync,version=process.version){
  if(!supportedNode(version))throw Error('Use Node 24.19 or a newer Node 24 release.');
  if(args.some(a=>!['--check','--skip-install','--offline'].includes(a)))throw Error('Supported setup options: --check, --skip-install, --offline');
  if(process.platform!=='linux'||process.arch!=='x64')throw Error('Supported runtime: Linux x86_64.');
  const steps=[];
  if(!args.includes('--skip-install'))steps.push(['npm','ci','--ignore-scripts','--no-fund',...(args.includes('--offline')?['--offline']:[])]);
  steps.push(['rustup','run','1.99.1','cargo','build','--workspace','--locked','--target-dir',resolve(root,'target'),...(args.includes('--offline')?['--offline']:[])],['npm','run','build'],[binary,'--version']);
  if(!args.includes('--check'))for(const [command,...params] of steps){
    if(command==='npm'&&!process.env.npm_execpath)throw Error('Run this command through npm run setup.');
    const result=run(command==='npm'?process.execPath:command,command==='npm'?[process.env.npm_execpath,...params]:params,{cwd:root,stdio:'inherit'});
    if(result.error||result.status!==0)throw Error('Setup failed at '+[command,...params].join(' ')+'. Install pinned prerequisites and retry.');
  }
  return {executed:!args.includes('--check'),steps,capability:'local-runtime',runtimePrepared:!args.includes('--check'),engineReady:false,scannerReady:false};
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    if(process.argv[2]==='doctor'){
      let prepared=false;try{await requireSetup();prepared=spawnSync(binary,['--version'],{cwd:root,encoding:'utf8'}).stdout?.trim()==='cipherlint 0.1.0';}catch{}
      console.log(JSON.stringify({nodeSupported:supportedNode(process.version),runtimePrepared:prepared,scannerReady:false,start:'npm start',next:'npm run plan -- next'},null,2));
      if(!prepared||!supportedNode(process.version))process.exitCode=1;
    }else{
      const args=process.argv.slice(3);
      if(!args.includes('--check'))await rm(marker,{force:true});
      const outcome=setup(args);
      if(outcome.executed){await mkdir(dirname(marker),{recursive:true});const temp=marker+'.tmp';await writeFile(temp,JSON.stringify({schemaVersion:1,engine:'cipherlint',version:'0.1.0',binarySha256:await binaryDigest()})+'\n',{mode:0o600});await rename(temp,marker);}
      console.log(JSON.stringify({...outcome,start:'npm start',note:'Runtime health is not scanner readiness. Full product requires C30.'},null,2));
    }
  }catch(e){console.error(e.message);process.exitCode=1;}
}
