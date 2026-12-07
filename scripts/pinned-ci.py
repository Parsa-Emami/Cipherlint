#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Trusted CI adapter. Never run from the untrusted checkout."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile

MAX_BINARY = 128 * 1024 * 1024
MAX_REPORT = 1048576
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
VALIDATOR = Path(__file__).resolve().with_name("validate-sarif.py")

class Failure(Exception):
    def __init__(self, code, status):
        self.code, self.status = code, status

def bounded(path, cap):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_size > cap:
            raise Failure("invalid_prerequisite", 2)
        data = f.read(cap+1)
        if len(data)>cap:
            raise Failure("size_limit", 2)
        return data

def load(data):
    def unique(pairs):
        out = {}
        for k,v in pairs:
            if k in out: raise Failure("invalid_json", 2)
            out[k] = v
        return out
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(Failure("invalid_json", 2)))

def invoke(args, data=b"", timeout=140):
    # Fixed trusted executables, no shell or inherited token / loader environment.
    # Engine enforces C21 worker limits. Adapter stdout is bounded by the engine
    # and checked again; trusted pinned binary is a prerequisite, not a sandbox.
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=ENV, cwd="/",
                          start_new_session=True) as p:
        try:
            out,_ = p.communicate(data, timeout=timeout)
        except subprocess.TimeoutExpired:
            try: os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            p.communicate()
            raise Failure("deadline_exceeded", 4)
        if len(out)>MAX_REPORT: raise Failure("size_limit", 2)
        return p.returncode,out

def directory(path):
    # All caller-owned trusted paths are absolute and canonical. Reject a
    # symlink at any existing component, rather than following it.
    p=Path(path)
    if not p.is_absolute() or p.resolve(strict=True)!=p or not p.is_dir():
        raise Failure("invalid_prerequisite", 2)
    return p

def outside(path, root):
    if path == root or root in path.parents or path.resolve(strict=False)!=path:
        raise Failure("unsafe_ci_path", 2)

def main(a):
    if not re.fullmatch(r"[0-9a-f]{64}",a.sha256) or not re.fullmatch(r"\d+\.\d+\.\d+",a.version) or not re.fullmatch(r"[0-9a-f]{40}",a.source_commit):
        raise Failure("invalid_pin",2)
    root=directory(a.root)
    binary=Path(a.binary); config=Path(a.config); schema=Path(a.schema); output=Path(a.output)
    for p in (binary,config,schema,output,VALIDATOR):
        if not p.is_absolute(): raise Failure("invalid_prerequisite",2)
        outside(p,root)
    directory(output.parent)
    if output.exists() or output.is_symlink(): raise Failure("output_exists",2)
    wire=bounded(config,MAX_REPORT)
    cfg=load(wire)
    if not isinstance(cfg,dict) or cfg.get("schema_version")!="1": raise Failure("invalid_config",2)
    # Never replace a configured rule pack pin with a value from the target.
    with tempfile.TemporaryDirectory(prefix="cipherlint-pinned-",dir=output.parent) as temp:
        private=Path(temp)
        data=bounded(binary,MAX_BINARY)
        if hashlib.sha256(data).hexdigest()!=a.sha256: raise Failure("binary_digest_mismatch",2)
        exe=private/"cipherlint"
        exe.write_bytes(data); exe.chmod(0o500)
        code,version=invoke([str(exe),"--version"],timeout=10)
        if code!=0 or version!=("cipherlint "+a.version+"\n").encode(): raise Failure("binary_version_mismatch",2)
        code,digest=invoke([str(exe),"findings-digest"],timeout=10)
        if code!=0: raise Failure("provider_unavailable",3)
        if not re.fullmatch(rb"[0-9a-f]{64}\n",digest) or cfg.get("rule_pack_digest")!=digest.decode().strip(): raise Failure("rule_pack_mismatch",2)
        code,report=invoke([str(exe),"check-findings","--config","-","--root",str(root),"--format","sarif"],wire)
        if code in (2,4): raise Failure("analysis_rejected" if code==2 else "analysis_cancelled_or_timed_out",code)
        if code not in (0,3): raise Failure("engine_failed",3)
        value=load(report)
        if value.get("kind")=="cli-error": raise Failure("analysis_incomplete",3)
        if value.get("version")!="2.1.0" or len(value.get("runs",[]))!=1: raise Failure("invalid_sarif",3)
        run=value["runs"][0]
        invocation=run["invocations"][0]
        if invocation["exitCode"]!=code or invocation["executionSuccessful"]!=(code==0) or run["properties"]["rulePackDigest"]!=cfg["rule_pack_digest"]: raise Failure("invalid_sarif",3)
        if run["tool"]["driver"]["version"]!=a.version: raise Failure("invalid_sarif",3)
        # Independently validate against checksum-pinned official schema, locally.
        status,_=invoke(["/usr/bin/python3","-I","-B",str(VALIDATOR),"--schema",str(schema)],report,timeout=20)
        if status!=0: raise Failure("sarif_validation_failed",3)
        results=run["results"]
        coverage=run["properties"]["coverage"]
        if len(results)!=coverage["finding_count"]: raise Failure("invalid_sarif",3)
        # Treat source-only suppression as visible and non-authoritative.
        # Incomplete coverage takes priority over any findings.
        outcome=3 if code==3 else 1 if results else 0
        stage=private/"report.sarif"
        with stage.open("xb") as f:
            f.write(report); f.flush(); os.fsync(f.fileno())
        # Atomic no-clobber publication; same filesystem, trusted output parent.
        os.link(stage,output,follow_symlinks=False)
        fd=os.open(output.parent,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
        print(json.dumps({"schema_version":"1","kind":"ci-outcome","status":{0:"candidate_pass",1:"policy_violation",3:"incomplete"}[outcome],"exit_code":outcome,"findings":len(results),"binary_sha256":a.sha256,"source_commit":a.source_commit,"engine_version":a.version,"report_sha256":hashlib.sha256(report).hexdigest(),"scan_performed":False},separators=(",",":")))
        return outcome

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("binary","sha256","version","source-commit","config","root","schema","output"): p.add_argument("--"+arg,required=True)
    try:
        sys.exit(main(p.parse_args()))
    except Failure as e:
        print(json.dumps({"schema_version":"1","kind":"ci-error","code":e.code,"exit_code":e.status,"scan_performed":False}),file=sys.stderr);sys.exit(e.status)
    except (ValueError,TypeError,KeyError,IndexError,AttributeError,RecursionError):
        print('{"schema_version":"1","kind":"ci-error","code":"invalid_contract","exit_code":2,"scan_performed":false}',file=sys.stderr);sys.exit(2)
    except OSError:
        print('{"schema_version":"1","kind":"ci-error","code":"io_or_missing_prerequisite","exit_code":3,"scan_performed":false}',file=sys.stderr);sys.exit(3)
