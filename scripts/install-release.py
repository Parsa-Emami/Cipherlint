#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Private Linux candidate installation; never executes package content."""
import argparse, errno, fcntl, importlib.util, json, os, re, shutil, stat, subprocess, sys, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("package_full", ROOT/"scripts/package-full.py")
pkg=importlib.util.module_from_spec(spec);spec.loader.exec_module(pkg)
def need(ok,code):pkg.need(ok,code)
def locked(root):
    pkg.private(root)
    fd=os.open(root/"writer.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        st=os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and not st.st_mode&0o077,"unsafe_lock")
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise pkg.Failure("writer_busy")
        return fd
    except BaseException:
        os.close(fd);raise
def publish_state(root,value):
    fd,name=tempfile.mkstemp(prefix=".state-",dir=root)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(pkg.wire(value));f.flush();os.fsync(f.fileno())
        os.replace(name,root/"state.json");pkg.sync(root)
    finally:
        if os.path.exists(name):os.unlink(name)
def initialize(root,fingerprint):
    need(re.fullmatch("[a-f0-9]{64}",fingerprint),"invalid_fingerprint")
    pkg.private(root.parent)
    root.mkdir(mode=0o700) # explicit, never reset an existing authority
    pkg.sync(root.parent)
    fd=locked(root)
    try:publish_state(root,{"schema_version":1,"signer":fingerprint,"floor":0,"active":None})
    finally:os.close(fd)
def load(root):
    state=root/"state.json";s=state.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,"unsafe_authority")
    v=pkg.decode(pkg.read(state,16384))
    need(isinstance(v,dict) and set(v)=={"schema_version","signer","floor","active"} and v["schema_version"]==1 and isinstance(v["signer"],str) and re.fullmatch("[a-f0-9]{64}",v["signer"]) and type(v["floor"]) is int and 0<=v["floor"]<=9007199254740991,"invalid_authority")
    a=v["active"]
    if v["floor"]==0:need(a is None,"invalid_authority")
    else:
        need(isinstance(a,dict) and set(a)=={"revision","sha256","source_commit","source_tree"} and a["revision"]==v["floor"] and isinstance(a["sha256"],str) and re.fullmatch("[a-f0-9]{64}",a["sha256"]),"invalid_authority")
        pkg.private(root/("release-"+str(a["revision"])))
        need(isinstance(a["source_commit"],str) and re.fullmatch("[a-f0-9]{40}",a["source_commit"]) and isinstance(a["source_tree"],str) and re.fullmatch("[a-f0-9]{40}",a["source_tree"]),"invalid_authority")
        generation=root/("release-"+str(a["revision"]))
        m,data=pkg.inspect(pkg.read(generation/"archive.zip",pkg.CAP),a["sha256"])
        need(m["source_commit"]==a["source_commit"] and m["source_tree"]==a["source_tree"],"source_identity_mismatch")
        verify_payload(generation/"payload",data)
    return v
def private_dir(path):
    pkg.private(path)
    need(stat.S_IMODE(path.lstat().st_mode)==0o700,"unsafe_payload_directory")
def mkdir_payload(payload,parent):
    # pathlib parents=True applies its mode only to the final directory.
    current=payload
    for part in parent.relative_to(payload).parts:
        current=current/part
        try:current.mkdir(mode=0o700)
        except FileExistsError:pass
        private_dir(current)
def walk_error(error):raise error
def verify_payload(payload,data):
    private_dir(payload)
    actual=set()
    expected_dirs={p.as_posix() for name in data for p in Path(name).parents if p!=Path(".")}
    actual_dirs=set()
    for directory,dirs,files in os.walk(payload,followlinks=False,onerror=walk_error):
        for name in dirs:
            p=Path(directory)/name;private_dir(p)
            actual_dirs.add(p.relative_to(payload).as_posix())
        for name in files:
            p=Path(directory)/name;rel=p.relative_to(payload).as_posix();actual.add(rel)
            need(rel in data,"unexpected_payload")
            s=p.lstat();mode=0o500 if rel=="target/debug/cipherlint" else 0o400
            need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==mode and pkg.read(p,pkg.LIMIT)==data[rel],"installed_payload_changed")
    need(actual==set(data),"missing_payload")
    need(actual_dirs==expected_dirs,"unexpected_payload_directory")
def verify_generation(dest,stage,data):
    pkg.private(dest)
    names={"archive.zip","evidence.json","signature","key.pem","payload"}
    need({p.name for p in dest.iterdir()}==names,"unexpected_generation_content")
    for name,cap in [("archive.zip",pkg.CAP),("evidence.json",16384),("signature",64),("key.pem",16384)]:
        p=dest/name;s=p.lstat()
        need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o400 and pkg.read(p,cap)==pkg.read(stage/name,cap),"unaccepted_generation_conflict")
    verify_payload(dest/"payload",data)
def copy_private(src,dest,cap):
    pkg.write(dest,pkg.read(src,cap),0o400)
def install(root,archive,evidence,signature,key,checkpoint=lambda _:None,rollback=False):
    fd=locked(root)
    stage=None
    try:
        v=load(root)
        stage=Path(tempfile.mkdtemp(prefix=".candidate-",dir=root))
        for src,name,cap in [(archive,"archive.zip",pkg.CAP),(evidence,"evidence.json",16384),(signature,"signature",64),(key,"key.pem",16384)]:copy_private(src,stage/name,cap)
        # Verify only the private captured bytes; never reopen the external archive.
        cmd=["node",str(ROOT/"scripts/verify-release.mjs"),"--archive",str(stage/"archive.zip"),"--evidence",str(stage/"evidence.json"),"--signature",str(stage/"signature"),"--trusted-key",str(stage/"key.pem"),"--trusted-fingerprint",v["signer"],"--minimum-revision",str(v["floor"])]
        res=subprocess.run(cmd,capture_output=True,timeout=60)
        if res.returncode:
            try:code=json.loads(res.stderr)["code"]
            except (ValueError,KeyError,TypeError):code="signature_verifier_failed"
            raise pkg.Failure(code)
        result=pkg.decode(res.stdout)
        need(result["status"]=="signature_verified","invalid_verifier_result")
        blob=pkg.read(stage/"archive.zip",pkg.CAP)
        m,data=pkg.inspect(blob,result["archive_sha256"])
        need(m["source_commit"]==result["source_commit"] and m["source_tree"]==result["source_tree"],"source_identity_mismatch")
        revision=result["revision"]
        dest=root/("release-"+str(revision))
        if rollback:
            need(v["active"] is not None and v["active"]["sha256"]!=result["archive_sha256"],"rollback_requires_different_artifact")
            # A rollback is a new, freshly signed authority, never an old
            # revision or state restore. Compatibility must be established
            # by the operator on separately preserved data before invocation.
        # A complete orphan generation may be resumed only if all captured
        # signed bytes and every extracted file match. Unknown bytes survive.
        if dest.exists() or dest.is_symlink():
            verify_generation(dest,stage,data)
        else:
            payload=stage/"payload";payload.mkdir(mode=0o700)
            for name,b in data.items():
                p=payload/name;mkdir_payload(payload,p.parent)
                pkg.write(p,b,0o500 if name=="target/debug/cipherlint" else 0o400)
            verify_payload(payload,data)
            for directory,_,_ in os.walk(payload,topdown=False):pkg.sync(Path(directory))
            pkg.sync(stage)
            checkpoint("staged")
            os.rename(stage,dest);stage=None;pkg.sync(root)
        checkpoint("generation_published")
        active={"revision":revision,"sha256":result["archive_sha256"],"source_commit":result["source_commit"],"source_tree":result["source_tree"]}
        publish_state(root,{"schema_version":1,"signer":v["signer"],"floor":revision,"active":active})
        checkpoint("authority_published")
        return {"status":"rollback_candidate" if rollback else "installed_candidate","active":active,"payload":str(dest/"payload")}
    finally:
        if stage is not None:shutil.rmtree(stage)
        os.close(fd)
def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest="command",required=True)
    i=s.add_parser("init");i.add_argument("--root",required=True,type=Path);i.add_argument("--fingerprint",required=True)
    for command in ["install","rollback"]:
        a=s.add_parser(command)
        for k in ["root","archive","evidence","signature","key"]:a.add_argument("--"+k,type=Path,required=True)
        if command=="rollback":a.add_argument("--compatibility-confirmed",action="store_true",required=True)
    o=s.add_parser("status");o.add_argument("--root",type=Path,required=True)
    v=p.parse_args()
    try:
        if v.command=="init":initialize(v.root,v.fingerprint);out={"status":"initialized"}
        elif v.command in ("install","rollback"):out=install(v.root,v.archive,v.evidence,v.signature,v.key,rollback=v.command=="rollback")
        else:
            fd=locked(v.root)
            try:out=load(v.root)
            finally:os.close(fd)
        print(json.dumps(out,sort_keys=True));return 0
    except (pkg.Failure,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
        print(json.dumps({"status":"error","code":str(e) if isinstance(e,pkg.Failure) else "disk_full" if isinstance(e,OSError) and e.errno in (errno.ENOSPC,errno.EDQUOT) else "invalid_input_or_io"}),file=sys.stderr);return 2
if __name__=="__main__":sys.exit(main())
