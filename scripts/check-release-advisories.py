#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fail-closed current advisory check for exact active Cargo and npm locks."""
import datetime, json, re, sys, tomllib, urllib.request
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
URL='https://api.osv.dev/v1/querybatch'
MAX=2*1024*1024
def queries(root):
    cargo=tomllib.loads((root/'Cargo.lock').read_text())['package']
    npm=json.loads((root/'package-lock.json').read_text())['packages']
    out=[]
    for x in cargo:
        if 'source' not in x: continue
        if x['source']!='registry+https://github.com/rust-lang/crates.io-index':raise ValueError('unapproved Cargo source')
        out.append({'package':{'ecosystem':'crates.io','name':x['name']},'version':x['version']})
    for path,x in npm.items():
        if not path: continue
        if not path.startswith('node_modules/') or not x.get('resolved','').startswith('https://registry.npmjs.org/'):raise ValueError('unapproved npm source')
        out.append({'package':{'ecosystem':'npm','name':path.split('node_modules/')[-1]},'version':x['version']})
    if not 0<len(out)<=500:raise ValueError('unsupported lock inventory size')
    if any(not isinstance(x['version'],str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?',x['version']) or not x['package']['name'] for x in out):raise ValueError('invalid non-exact lock version')
    return out
def findings(query,response):
    results=response.get('results') if isinstance(response,dict) else None
    if not isinstance(results,list) or len(results)!=len(query):raise ValueError('incomplete OSV response')
    out=[]
    for q,r in zip(query,results):
        if not isinstance(r,dict) or r.get('next_page_token') or set(r)-{'vulns'}:raise ValueError('incomplete or malformed OSV result')
        vulns=r.get('vulns',[])
        if not isinstance(vulns,list):raise ValueError('malformed advisory list')
        for v in vulns:
            if not isinstance(v,dict) or not isinstance(v.get('id'),str) or not v['id']:raise ValueError('invalid advisory identity')
            out.append({'ecosystem':q['package']['ecosystem'],'name':q['package']['name'],'version':q['version'],'id':v['id']})
    return out
def main():
    q=queries(ROOT)
    req=urllib.request.Request(URL,data=json.dumps({'queries':q}).encode(),headers={'Content-Type':'application/json','User-Agent':'CipherLint-C40'})
    with urllib.request.urlopen(req,timeout=45) as r:
        if r.geturl()!=URL or r.status!=200:raise ValueError('unexpected OSV response')
        body=r.read(MAX+1)
    if len(body)>MAX:raise ValueError('oversize OSV response')
    result=findings(q,json.loads(body))
    print(json.dumps({'source':URL,'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'queried':len(q),'advisories':result,'passed':not result},sort_keys=True))
    return 1 if result else 0
if __name__=='__main__':
    try:sys.exit(main())
    except (OSError,ValueError,KeyError,TypeError) as e:
        print('ADVISORY CHECK BLOCKED: '+str(e),file=sys.stderr);sys.exit(2)
