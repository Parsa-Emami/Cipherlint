#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Checksum-pinned Linux candidate package. Not release authenticity."""
import argparse, errno, fcntl, hashlib, io, json, os, platform, re, shutil, stat, subprocess, sys, tempfile, zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
TARGET="x86_64-unknown-linux-gnu"
VERSION="0.1.0"
MAX=128*1024*1024
SMALL=1048576
RULES=["foundation.json","hash-kdf.yaml","key-nonce.yaml","randomness.yaml","tls.yaml"]
CAPS={"bin/cipherlint":96*1024*1024, "LICENSE":SMALL,"NOTICE":SMALL,"Cargo.lock":SMALL,
      "dependency-inventory.json":SMALL,"README.md":SMALL,
      **{"rules/"+r:SMALL for r in RULES},
      **{"examples/"+n:SMALL for n in ["config.json","unsafe.py","safe.py","invalid.py","expected.json"]}}
ENV={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C.UTF-8"}
class Failure(Exception): pass
def need(ok,code):
    if not ok: raise Failure(code)
def sha(b): return hashlib.sha256(b).hexdigest()
def hex64(s): return isinstance(s,str) and re.fullmatch("[0-9a-f]{64}",s) is not None
def wire(v): return (json.dumps(v,sort_keys=True,separators=(",",":"))+"\n").encode()
def decode(b):
    def unique(pairs):
        d={}
        for k,v in pairs:
            need(k not in d,"invalid_manifest");d[k]=v
        return d
    return json.loads(b.decode("utf-8"),object_pairs_hook=unique)
def supported():
    need(platform.system()=="Linux" and platform.machine()=="x86_64" and platform.libc_ver()[0]=="glibc" and Path("/usr/bin/sha256sum").is_file(),"unsupported_platform")
def read(p,cap):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_size<=cap,"invalid_file")
        b=f.read(cap+1);need(len(b)==s.st_size and len(b)<=cap,"invalid_file");return b
def write(p,b,mode=0o400):
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode),"wb") as f:
        f.write(b);f.flush();os.fsync(f.fileno())
def sync(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
def private(p):
    need(p.is_absolute() and p.resolve(strict=True)==p,"unsafe_install_path")
    s=p.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and s.st_mode&0o077==0,"unsafe_install_path")
def engine(exe,args,cwd):
    p=subprocess.run([str(exe),*args],cwd=cwd,env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10)
    need(p.returncode==0 and len(p.stdout)<=256,"engine_verification_failed");return p.stdout
def identity(exe,cwd):
    need(engine(exe,["--version"],cwd)==("cipherlint "+VERSION+"\n").encode(),"engine_version_mismatch")
    d=engine(exe,["findings-digest"],cwd).decode().strip();need(hex64(d),"invalid_rule_digest");return d
def command(*args):
    return subprocess.check_output(args,cwd=ROOT,timeout=30).decode().strip()
def build(out):
    supported()
    need(not command("git","status","--porcelain","--untracked-files=normal"),"dirty_source")
    need(out.is_absolute() and out.parent.resolve(strict=True)==out.parent and not out.exists() and not out.is_symlink(),"unsafe_output_path")
    commit=command("git","rev-parse","HEAD");tree=command("git","rev-parse","HEAD^{tree}")
    source=command("/usr/bin/python3","-I","-B","scripts/source_identity.py")
    subprocess.run(["/usr/bin/python3","-I","-B","scripts/verify-active-lock.py"],cwd=ROOT,check=True,timeout=30)
    subprocess.run(["node","scripts/verify-resources.mjs"],cwd=ROOT,check=True,timeout=30)
    rust=command("rustup","run","1.99.1","rustc","--version");cargo=command("rustup","run","1.99.1","cargo","--version")
    need(rust.startswith("rustc 1.99.1 ") and cargo.startswith("cargo 1.99.1 "),"toolchain_mismatch")
    with tempfile.TemporaryDirectory(prefix="c26-build-") as tmp:
        subprocess.run(["rustup","run","1.99.1","cargo","build","--release","--locked","--offline","--target",TARGET,"--target-dir",tmp,"-p","cipherlint-cli"],cwd=ROOT,check=True,timeout=600)
        exe=Path(tmp)/TARGET/"release/cipherlint";d=identity(exe,Path(tmp));b=read(exe,CAPS["bin/cipherlint"])
    need(b[:4]==b"\x7fELF","invalid_binary")
    inv=decode(read(ROOT/"docs/engineering/toolchain-lock.json",SMALL))
    data={"bin/cipherlint":b,"LICENSE":read(ROOT/"LICENSE",SMALL),"NOTICE":read(ROOT/"NOTICE",SMALL),
          "Cargo.lock":read(ROOT/"Cargo.lock",SMALL),"README.md":read(ROOT/"docs/engineering/NATIVE_PACKAGE.md",SMALL),
          "dependency-inventory.json":wire({"schema_version":1,"scope":"all locked native registry crates, including build dependencies","crates":inv["crates"],"redistribution_status":"candidate inventory; full notices/SBOM C31"})}
    for r in RULES: data["rules/"+r]=read(ROOT/"rules"/r,SMALL)
    for n in ["config.json","unsafe.py","safe.py","invalid.py","expected.json"]: data["examples/"+n]=read(ROOT/"tests/fixtures/cipherlint/C26"/n,SMALL)
    cfg=decode(data["examples/config.json"]);cfg["rule_pack_digest"]=d;data["examples/config.json"]=wire(cfg)
    need(set(data)==set(CAPS),"missing_payload")
    m={"schema_version":1,"project":"CipherLint","version":VERSION,"target":TARGET,"scanner_ready":False,
       "scope":"native-candidate-analysis","source_commit":commit,"source_tree":tree,"source_identity":source,
       "rustc":rust,"cargo":cargo,"rule_pack_digest":d,"files":{n:{"sha256":sha(b),"bytes":len(b)} for n,b in data.items()}}
    data["manifest.json"]=wire(m)
    need(not command("git","status","--porcelain","--untracked-files=normal") and command("git","rev-parse","HEAD")==commit,"source_changed")
    stage=Path(tempfile.mkdtemp(prefix=".c26-package-",dir=out.parent))
    try:
        name="cipherlint-"+VERSION+"-"+TARGET+".zip";archive=stage/name
        with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_STORED,allowZip64=False) as z:
            for n,b in sorted(data.items()):
                i=zipfile.ZipInfo(n,(1980,1,1,0,0,0));i.create_system=3;i.external_attr=(stat.S_IFREG|(0o500 if n=="bin/cipherlint" else 0o400))<<16;z.writestr(i,b)
        with archive.open("rb") as f: os.fsync(f.fileno())
        checksum=sha(read(archive,MAX));write(stage/"SHA256SUMS.txt",(checksum+"  "+name+"\n").encode());write(stage/"install-native.py",read(Path(__file__),SMALL),0o500)
        sync(stage);need(not out.exists() and not out.is_symlink(),"output_exists");os.rename(stage,out);sync(out.parent)
    finally:
        if stage.exists():shutil.rmtree(stage)
    print(json.dumps({"marker":"C26_NATIVE_BUILD","archive":name,"archive_sha256":checksum,"binary_sha256":m["files"]["bin/cipherlint"]["sha256"],"rule_pack_digest":d,"source_commit":commit,"source_tree":tree,"source_identity":source,"target":TARGET,"version":VERSION},sort_keys=True))
def inspect(archive,expected):
    need(hex64(expected),"invalid_checksum");raw=read(archive,MAX);need(sha(raw)==expected,"checksum_mismatch")
    caps={**CAPS,"manifest.json":SMALL}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist();need(len(infos)==len(caps) and set(i.filename for i in infos)==set(caps),"invalid_archive_members")
        data={}
        for i in infos:
            need(i.compress_type==zipfile.ZIP_STORED and not i.flag_bits&1 and stat.S_ISREG(i.external_attr>>16) and i.file_size<=caps[i.filename] and i.compress_size==i.file_size,"invalid_archive_member")
            data[i.filename]=z.read(i);need(len(data[i.filename])==i.file_size,"invalid_archive_member")
    m=decode(data.pop("manifest.json"))
    need(set(m)=={"schema_version","project","version","target","scanner_ready","scope","source_commit","source_tree","source_identity","rustc","cargo","rule_pack_digest","files"} and m["schema_version"]==1 and m["project"]=="CipherLint" and m["version"]==VERSION and m["target"]==TARGET and m["scanner_ready"] is False and m["scope"]=="native-candidate-analysis" and re.fullmatch("[0-9a-f]{40}",m["source_commit"]) and re.fullmatch("[0-9a-f]{40}",m["source_tree"]) and re.fullmatch("sha256:[0-9a-f]{64}",m["source_identity"]) and m["rustc"].startswith("rustc 1.99.1 ") and m["cargo"].startswith("cargo 1.99.1 ") and hex64(m["rule_pack_digest"]),"invalid_manifest")
    need(m["files"]=={n:{"sha256":sha(b),"bytes":len(b)} for n,b in data.items()},"payload_checksum_mismatch")
    need(data["bin/cipherlint"][:4]==b"\x7fELF" and decode(data["examples/config.json"])["rule_pack_digest"]==m["rule_pack_digest"],"invalid_manifest")
    data["manifest.json"]=wire(m);return m,data
# Never delete unexpected content when recovering a reserved staging directory.
# Partial regular payloads are allowed; unknown names and links are preserved.
def recover_stage(stage):
    private(stage)
    for root,dirs,files in os.walk(stage,followlinks=False):
        for d in dirs:
            p=Path(root)/d;private(p);need(p.relative_to(stage).as_posix() in {"bin","rules","examples"},"unexpected_stage_content")
        for n in files:
            p=Path(root)/n;k=p.relative_to(stage).as_posix();s=p.lstat()
            need(k in {*CAPS,"manifest.json"} and stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1,"unexpected_stage_content")
    shutil.rmtree(stage)
def verify(dest,data):
    private(dest);found=set()
    for root,dirs,files in os.walk(dest,followlinks=False):
        for d in dirs:
            p=Path(root)/d;private(p);need(p.relative_to(dest).as_posix() in {"bin","rules","examples"},"installed_payload_changed")
        for n in files:
            p=Path(root)/n;k=p.relative_to(dest).as_posix();s=p.lstat()
            need(k in data and read(p,MAX)==data[k] and s.st_uid==os.getuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==(0o500 if k=="bin/cipherlint" else 0o400),"installed_payload_changed");found.add(k)
    need(found==set(data),"installed_payload_changed")
def install(archive,expected,prefix,checkpoint=lambda _:None):
    supported();private(prefix);m,data=inspect(archive,expected)
    dest=prefix/("cipherlint-"+VERSION+"-"+expected);stage=prefix/".cipherlint-stage"
    fd=os.open(prefix/".cipherlint-install.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and s.st_mode&0o077==0,"unsafe_install_path")
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Failure("installer_busy")
        if stage.exists() or stage.is_symlink():recover_stage(stage);sync(prefix)
        replay=dest.exists() or dest.is_symlink()
        if replay:verify(dest,data);need(identity(dest/"bin/cipherlint",dest)==m["rule_pack_digest"],"rule_pack_mismatch");sync(prefix)
        else:
            stage.mkdir(mode=0o700)
            try:
                for n,b in sorted(data.items()):
                    p=stage/n;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);write(p,b,0o500 if n=="bin/cipherlint" else 0o400)
                verify(stage,data);need(identity(stage/"bin/cipherlint",stage)==m["rule_pack_digest"],"rule_pack_mismatch")
                for p,_,_ in os.walk(stage,topdown=False):sync(Path(p))
                checkpoint("staged");need(not dest.exists() and not dest.is_symlink(),"output_exists");os.rename(stage,dest)
                checkpoint("published");sync(prefix)
            finally:
                if stage.exists():shutil.rmtree(stage)
        return {"schema_version":"1","kind":"native-install","status":"installed","replayed":replay,"archive_sha256":expected,"binary_sha256":m["files"]["bin/cipherlint"]["sha256"],"rule_pack_digest":m["rule_pack_digest"],"source_commit":m["source_commit"],"source_tree":m["source_tree"],"target":TARGET,"version":VERSION,"install_dir":str(dest),"scanner_ready":False}
    finally:os.close(fd)
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="command",required=True)
    b=sub.add_parser("build");b.add_argument("--output",required=True,type=Path)
    i=sub.add_parser("install");i.add_argument("--archive",required=True,type=Path);i.add_argument("--sha256",required=True);i.add_argument("--prefix",required=True,type=Path)
    a=p.parse_args()
    try:
        if a.command=="build":build(a.output)
        else:print(json.dumps(install(a.archive,a.sha256,a.prefix),sort_keys=True))
        return 0
    except (Failure,OSError,ValueError,KeyError,TypeError,AttributeError,RuntimeError,zipfile.BadZipFile,subprocess.SubprocessError) as e:
        code=str(e) if isinstance(e,Failure) else "disk_full" if isinstance(e,OSError) and e.errno in (errno.ENOSPC,errno.EDQUOT) else "io_or_invalid_package"
        print(json.dumps({"schema_version":"1","kind":"native-package-error","status":"error","code":code,"scanner_ready":False}),file=sys.stderr);return 2
if __name__=="__main__":sys.exit(main())
