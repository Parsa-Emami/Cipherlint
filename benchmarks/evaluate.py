#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Versioned static-only candidate quality evaluation; no target execution."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
from fractions import Fraction

RULES = ("weak-rng-key-generation","hardcoded-key","fixed-aead-nonce","reused-aead-nonce","password-fast-hash","password-low-work-pbkdf2","tls-verification-disabled")
LANG = ("php","python")
SPLITS = ("development","held-out")
MAX = 1048576
class Failure(Exception):
    def __init__(self, code, exit_code=2):
        self.code, self.exit_code = code, exit_code
def require(ok, code="invalid_corpus", exit_code=2):
    if not ok: raise Failure(code, exit_code)
def digest(data): return hashlib.sha256(data).hexdigest()
def load(data):
    def unique(pairs):
        out={}
        for k,v in pairs:
            require(k not in out, "duplicate_member")
            out[k]=v
        return out
    return json.loads(data.decode("utf-8"),object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(Failure("invalid_json")))
def exact(obj,keys): require(type(obj) is dict and set(obj)==set(keys.split()))
def read(path, cap=MAX):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno());require(stat.S_ISREG(s.st_mode) and s.st_size<=cap,"size_limit")
        b=f.read(cap+1);require(len(b)<=cap,"size_limit");return b
def corpus(raw):
    m=load(raw);exact(m,"schema_version dataset_version license label_review unit rules cases")
    require(m["schema_version"]=="1" and m["dataset_version"]=="1.0.0" and m["license"]=="Apache-2.0")
    require(isinstance(m["label_review"],str) and 0<len(m["label_review"])<=512 and m["unit"]=="binary presence of each of seven rules per source sample; not occurrence/localization accuracy")
    require(m["rules"]==[{"id":r,"version":"1"} for r in RULES])
    require(type(m["cases"]) is list and 1<=len(m["cases"])<=128,"corpus_size_limit")
    seen=set();sources=set();groups={}
    for c in m["cases"]:
        exact(c,"id language split target_rule expected_rules rationale source")
        require(type(c["id"]) is str and re.fullmatch(r"[a-z0-9-]{1,80}",c["id"]) and c["id"] not in seen);seen.add(c["id"])
        require(c["language"] in LANG and c["split"] in SPLITS and c["target_rule"] in RULES)
        require(type(c["source"]) is str and 0<len(c["source"].encode())<=16384 and type(c["rationale"]) is str and 0<len(c["rationale"])<=512)
        key=(c["language"],digest(c["source"].encode()));require(key not in sources,"duplicate_sample");sources.add(key)
        expected=c["expected_rules"];require(type(expected) is list and expected==sorted(set(expected)) and all(r in RULES for r in expected))
        group=(c["split"],c["language"],c["target_rule"],c["target_rule"] in expected);groups[group]=groups.get(group,0)+1
    require(all(groups.get((s,l,r,p),0)>=1 for s in SPLITS for l in LANG for r in RULES for p in (True,False)),"missing_label_stratum")
    return m
def rounded(n,d):
    # Integer basis points, half-up, null denominator represented as -1.
    return (20000*n+d)//(2*d) if d else -1
def metrics(rows,rule=None):
    tp=fp=fn=tn=0
    for c in rows:
        for r in ([rule] if rule else RULES):
            a=r in c["expected"];b=r in c["observed"]
            if a and b:tp+=1
            elif b:fp+=1
            elif a:fn+=1
            else:tn+=1
    return {"tp":tp,"fp":fp,"fn":fn,"tn":tn,"precision_bp":rounded(tp,tp+fp),"recall_bp":rounded(tp,tp+fn),"f1_bp":rounded(2*tp,2*tp+fp+fn)}
def evaluate(binary,raw,deadline,cancel=False):
    m=corpus(raw)
    require(not cancel,"cancelled",4)
    binary_hash=digest(read(binary,128*MAX))
    def invoke(args,data=b""):
        require(not cancel,"cancelled",4)
        remaining=deadline-time.monotonic();require(remaining>0,"deadline_exceeded",4)
        try:
            p=subprocess.run([str(binary),*args],input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"},cwd="/",timeout=min(remaining,125))
        except subprocess.TimeoutExpired:raise Failure("deadline_exceeded",4)
        require(len(p.stdout)<=MAX,"output_size_limit",3)
        return p
    ver=invoke(["--version"]);require(ver.returncode==0 and re.fullmatch(rb"cipherlint \d+\.\d+\.\d+\n",ver.stdout),"provider_unavailable",3)
    pack=invoke(["findings-digest"]);require(pack.returncode==0 and re.fullmatch(rb"[0-9a-f]{64}\n",pack.stdout),"provider_unavailable",3)
    bundle=pack.stdout.decode().strip();results=[]
    with tempfile.TemporaryDirectory(prefix="cipherlint-benchmark-") as root:
        directory=Path(root)/"src";directory.mkdir()
        for c in sorted(m["cases"],key=lambda x:x["id"]):
            ext="py" if c["language"]=="python" else "php";name="src/sample."+ext
            path=Path(root)/name;path.write_bytes(c["source"].encode())
            try:
                cfg={"schema_version":"1","request_id":"benchmark-v1","targets":["src"],"languages":[c["language"]],"rule_pack_digest":bundle,"limits":{"max_file_bytes":16384,"max_total_bytes":16384,"max_files":1,"deadline_ms":min(120000,max(1,int((deadline-time.monotonic())*1000)))}}
                p=invoke(["check-findings","--config","-","--root",root],json.dumps(cfg).encode())
                if p.returncode==4:raise Failure("analysis_cancelled_or_deadline",4)
                require(p.returncode in (0,3),"analysis_failed",3)
                report=load(p.stdout)
                require(report.get("kind")=="stable-findings" and report.get("schema_version")=="1" and report.get("digest")==bundle and report.get("scan_performed") is False and report.get("exit_code")==p.returncode and report.get("status")==("evaluated" if p.returncode==0 else "incomplete"),"invalid_engine_report",3)
                require(len(report["files"])==1 and report["files"][0]["path"]==name and report["files"][0]["language"]==c["language"] and report["files"][0]["bytes"]==len(c["source"].encode()),"invalid_engine_coverage",3)
                findings=report["findings"];require(len(findings)==report["coverage"]["finding_count"] and len(findings)<=256,"invalid_engine_report",3)
                seen=set()
                for f in findings:
                    require(f["path"]==name and f["language"]==c["language"] and f["rule_id"] in RULES and f["rule_version"]=="1" and f["id"] not in seen,"invalid_engine_finding",3);seen.add(f["id"])
                results.append({"id":c["id"],"split":c["split"],"language":c["language"],"target_rule":c["target_rule"],"source_sha256":digest(c["source"].encode()),"expected":c["expected_rules"],"observed":sorted({f["rule_id"] for f in findings}),"finding_count":len(findings),"status":report["status"],"unresolved":report["coverage"]["unresolved"],"parsed":report["files"][0]["parsed"]})
            finally:path.unlink()
    groups=[]
    for split in SPLITS:
        for lang in (*LANG,"all"):
            subset=[c for c in results if c["split"]==split and (lang=="all" or c["language"]==lang)]
            for rule in (*RULES,"all"):
                groups.append({"split":split,"language":lang,"rule":rule,"samples":len(subset),"incomplete":sum(c["status"]=="incomplete" for c in subset),**metrics(subset,None if rule=="all" else rule)})
    require(binary_hash==digest(read(binary,128*MAX)),"binary_changed",3)
    require(time.monotonic()<deadline,"deadline_exceeded",4)
    canonical=json.dumps({**m,"cases":sorted(m["cases"],key=lambda c:c["id"])},sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
    return {"schema_version":"1","kind":"quality-evaluation","dataset_version":m["dataset_version"],"dataset_sha256":digest(canonical),"engine_version":ver.stdout.decode().strip().split()[1],"binary_sha256":binary_hash,"rule_pack_digest":bundle,"unit":"case-rule-presence","label_review":"implementation-agent-self-review","cases":results,"groups":groups,"scan_performed":False}
def main():
    p=argparse.ArgumentParser();p.add_argument("--binary",required=True);p.add_argument("--manifest",default=str(Path(__file__).with_name("corpus-manifest.json")));p.add_argument("--deadline-ms",type=int,default=120000);p.add_argument("--cancel",action="store_true")
    a=p.parse_args();require(1<=a.deadline_ms<=300000,"invalid_deadline");binary=Path(a.binary).absolute()
    require(binary.resolve(strict=True)==binary and binary.is_file(),"missing_prerequisite",3)
    result=evaluate(binary,read(a.manifest),time.monotonic()+a.deadline_ms/1000,a.cancel)
    print(json.dumps(result,sort_keys=True,separators=(",",":")))
if __name__=="__main__":
    try:main()
    except Failure as e:
        print(json.dumps({"kind":"quality-error","code":e.code,"exit_code":e.exit_code}),file=sys.stderr);sys.exit(e.exit_code)
    except (ValueError,TypeError,KeyError,IndexError,AttributeError,RecursionError):
        print('{"kind":"quality-error","code":"invalid_contract","exit_code":2}',file=sys.stderr);sys.exit(2)
    except OSError:
        print('{"kind":"quality-error","code":"missing_prerequisite_or_io","exit_code":3}',file=sys.stderr);sys.exit(3)
