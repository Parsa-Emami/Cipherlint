#!/usr/bin/env python3
"""Resolve official checksums or verify an exact committed lock; no engine claims."""
import argparse,base64,hashlib,json,os,pathlib,platform,re,subprocess,tomllib,urllib.request
ROOT=pathlib.Path(__file__).resolve().parents[1]
S=json.loads((ROOT/'docs/engineering/toolchain-selection.json').read_text())
L=ROOT/'docs/engineering/toolchain-lock.json'
C=ROOT/'tools/c02-probe/Cargo.lock'
def get(url):
    if not url.startswith(('https://static.rust-lang.org/','https://nodejs.org/','https://registry.npmjs.org/','https://index.crates.io/','https://static.crates.io/')): raise ValueError('unapproved URL '+url)
    with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'CipherLint-C02'}),timeout=120) as r:
        if not r.geturl().startswith('https://'): raise ValueError('insecure redirect')
        return r.read()
def sha(b): return hashlib.sha256(b).hexdigest()
def check(b,d):
    if not re.fullmatch('[0-9a-f]{64}',d) or sha(b)!=d: raise ValueError('checksum mismatch')
def run(*args):
    print('RUN '+' '.join(args),flush=True)
    return subprocess.check_output(args,cwd=ROOT,text=True).strip()
def cargo(*args): return run('cargo','+'+S['rust'],*args,'--manifest-path','tools/c02-probe/Cargo.toml')
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--resolve',action='store_true');a=ap.parse_args()
    if platform.system()!='Linux' or platform.machine()!='x86_64': raise ValueError('unsupported required platform')
    rusturl='https://static.rust-lang.org/dist/channel-rust-'+S['rust']+'.toml'
    raw=get(rusturl); digest=get(rusturl+'.sha256').decode().split()[0];check(raw,digest)
    m=tomllib.loads(raw.decode()); components={}
    for name in ('rustc','cargo','rust-std'):
        t=m['pkg'][name]['target'][S['platform']]
        if not t['available']: raise ValueError('unavailable '+name)
        check(get(t['xz_url']),t['xz_hash'])
        components[name]={'version':m['pkg'][name]['version'],'url':t['xz_url'],'sha256':t['xz_hash'],'license':'MIT OR Apache-2.0'}
    print('Official Rust component archives verified',flush=True)
    nodebase='https://nodejs.org/dist/v'+S['node']+'/'
    nodefile='node-v'+S['node']+'-linux-x64.tar.xz'
    nd=next(x.split()[0] for x in get(nodebase+'SHASUMS256.txt').decode().splitlines() if x.split()[-1]==nodefile)
    check(get(nodebase+nodefile),nd)
    npm_source='https://registry.npmjs.org/npm/'+S['npm']; npm=json.loads(get(npm_source)); nt=npm['dist']['tarball']; ni=npm['dist']['integrity']
    if ni!='sha512-'+base64.b64encode(hashlib.sha512(get(nt)).digest()).decode(): raise ValueError('npm integrity mismatch')
    if a.resolve: cargo('generate-lockfile')
    elif not C.is_file(): raise ValueError('Cargo.lock missing')
    cargo('fetch','--locked')
    lock=tomllib.loads(C.read_text()); meta=json.loads(cargo('metadata','--locked','--offline','--format-version','1'))
    byid={(p['name'],p['version']):p for p in meta['packages']}; crates=[]
    for p in lock['package']:
        if 'source' not in p: continue
        if p['source']!='registry+https://github.com/rust-lang/crates.io-index': raise ValueError('unapproved crate registry')
        n,v=p['name'],p['version']; pre='1' if len(n)==1 else '2' if len(n)==2 else '3/'+n[0] if len(n)==3 else n[:2]+'/'+n[2:4]
        index='https://index.crates.io/'+pre+'/'+n
        row=next(json.loads(x) for x in get(index).decode().splitlines() if json.loads(x)['vers']==v)
        if row['yanked'] or row['cksum']!=p['checksum']: raise ValueError('registry mismatch or yanked: '+n)
        cache=list((pathlib.Path(os.environ.get('CARGO_HOME',pathlib.Path.home()/'.cargo'))/'registry/cache').glob('*/'+n+'-'+v+'.crate'))
        if not cache: raise ValueError('archive missing '+n)
        check(cache[0].read_bytes(),p['checksum'])
        crates.append({'name':n,'version':v,'sha256':p['checksum'],'source':index,'archive':'https://static.crates.io/crates/'+n+'/'+n+'-'+v+'.crate','license':byid[(n,v)]['license']})
    npm_lock=json.loads((ROOT/'package-lock.json').read_text())
    packages=[{'path':k,'version':v['version'],'integrity':v['integrity'],'source':v['resolved'],'license':v['license']} for k,v in sorted(npm_lock['packages'].items()) if k]
    for name,d in S['fixtures'].items(): check((ROOT/'tests/fixtures/cipherlint/C01'/name).read_bytes(),d)
    versions={'node':run('node','--version'),'npm':run('node',os.environ['C02_NPM_CLI'],'--version'),'rust':run('rustc','+'+S['rust'],'--version'),'cargo':run('cargo','+'+S['rust'],'--version')}
    if versions['node']!='v'+S['node'] or versions['npm']!=S['npm'] or not versions['rust'].startswith('rustc '+S['rust']+' ') or not versions['cargo'].startswith('cargo '+S['rust']+' '): raise ValueError('version mismatch')
    result={'schema_version':1,'project':'CipherLint','platform':S['platform'],'rust':{'version':S['rust'],'manifest':rusturl,'sha256':digest,'components':components,'license':'MIT OR Apache-2.0'},'node':{'version':S['node'],'source':nodebase+'SHASUMS256.txt','archive':nodebase+nodefile,'sha256':nd,'license':'MIT'},'npm':{'version':S['npm'],'source':npm_source,'archive':nt,'integrity':ni,'license':npm['license']},'cargo_lock_sha256':sha(C.read_bytes()),'npm_lock_sha256':sha((ROOT/'package-lock.json').read_bytes()),'crates':sorted(crates,key=lambda x:(x['name'],x['version'])),'npm_packages':packages,'fixtures':S['fixtures'],'fixture_license':'Apache-2.0','rules':S['rules'],'optional':S['optional'],'source_build':'cargo fetch --locked --manifest-path tools/c02-probe/Cargo.toml; cargo run --locked --offline --manifest-path tools/c02-probe/Cargo.toml','redistribution':'Preserve upstream notices; MPL-covered files retain MPL obligations. Complete distributed notices and SBOM at C31.'}
    if a.resolve:
        print('C02_CARGO_LOCK_BASE64='+base64.b64encode(C.read_bytes()).decode(),flush=True)
        print('C02_LOCK_JSON='+json.dumps(result,separators=(',',':')),flush=True)
    elif result!=json.loads(L.read_text()): raise ValueError('official resources differ from committed lock')
    print('C02_VERSIONS='+json.dumps(versions),flush=True)
    print(cargo('run','--locked','--offline'))
    print('C02 resolution only' if a.resolve else 'C02 official resources and offline build verified')
if __name__=='__main__':main()
