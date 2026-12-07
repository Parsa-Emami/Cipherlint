#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""C31 full local distribution candidate; checksums are not signatures."""
import argparse, base64, contextlib, errno, fcntl, gzip, hashlib, io, json, os, re, shutil, stat, subprocess, sys, tarfile, tempfile, urllib.request, zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
TARGET="x86_64-unknown-linux-gnu"
ARCHIVE="cipherlint-0.1.0-linux-x86_64-full.zip"
SOURCE="CipherLint-source.tar.gz"
NAMES={ARCHIVE,"SHA256SUMS.txt"}
CAP=256*1024*1024
LIMIT=96*1024*1024
LICENSE_RE=re.compile(r"^(licen[cs]e|copying|copyright|notice|unlicense|third.party.notices)([._-].*)?$",re.I)
class Failure(Exception):pass
def need(ok,code):
    if not ok:raise Failure(code)
def sha(b):return hashlib.sha256(b).hexdigest()
def wire(v):return (json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode()
def decode(b):
    def unique(pairs):
        d={}
        for k,v in pairs:
            need(k not in d,"duplicate_json_key");d[k]=v
        return d
    return json.loads(b,object_pairs_hook=unique)
def run(args,env=None,timeout=600,cwd=ROOT):
    return subprocess.check_output(args,cwd=cwd,env=env,timeout=timeout,stderr=None)
def git(*args):return run(["git",*args],timeout=30).decode().strip()
def clean():need(not git("status","--porcelain","--untracked-files=normal"),"dirty_source")
def read(p,cap=LIMIT):
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_size<=cap,"invalid_file")
        b=f.read(cap+1);need(len(b)==s.st_size and len(b)<=cap,"invalid_file");return b
def write(p,b,mode=0o400):
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode),"wb") as f:
        f.write(b);f.flush();os.fsync(f.fileno())
def sync(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def private(p):
    need(p.is_absolute() and p.resolve(strict=True)==p,"unsafe_output_path")
    s=p.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and s.st_mode&0o077==0,"unsafe_output_path")
def safe(name):
    return isinstance(name,str) and len(name)<=512 and all(re.fullmatch(r"[A-Za-z0-9_.@+-]+",p) and p not in (".","..") for p in name.split("/"))
def listing(data):
    return {k:{"bytes":len(v),"sha256":sha(v)} for k,v in sorted(data.items())}
def fetch(url,expected,algorithm="sha256"):
    need(url.startswith(("https://static.rust-lang.org/","https://registry.npmjs.org/")),"unapproved_resource")
    with urllib.request.urlopen(url,timeout=60) as f:
        need(f.url.startswith(("https://static.rust-lang.org/","https://registry.npmjs.org/")),"unapproved_redirect")
        b=f.read(LIMIT+1)
    need(len(b)<=LIMIT,"resource_size_limit")
    actual=hashlib.sha256(b).hexdigest() if algorithm=="sha256" else "sha512-"+base64.b64encode(hashlib.sha512(b).digest()).decode()
    need(actual==expected,"resource_digest_mismatch");return b
def notices(raw,prefix,data):
    count=0
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:*") as t:
        for m in t:
            parts=m.name.split("/")
            if not m.isfile() or len(parts)<2 or not LICENSE_RE.fullmatch(parts[-1]):continue
            name="licenses/"+prefix+"/"+"/".join(parts[1:])
            need(safe(name) and name not in data and 0<m.size<=2*1024*1024,"invalid_license_text")
            with t.extractfile(m) as f:content=f.read(m.size+1)
            need(len(content)==m.size,"invalid_license_text");data[name]=content;count+=1
    need(count>0,"missing_license_text");return count
def inventory(data,inv,cache):
    components=[];records=[]
    allow={"MIT","Apache-2.0","BSD-3-Clause","ISC","MPL-2.0","Zlib","Unlicense","Unicode-3.0","Artistic-2.0"}
    def component(name,version,kind,license_,digest,scope,origin,path=None):
        need(set(re.findall(r"[A-Za-z0-9.-]+",license_))-{"OR","AND","WITH"}<=allow,"unapproved_license")
        key=kind+":"+name+"@"+version
        c={"type":"library","bom-ref":key,"name":name,"version":version,"licenses":[{"expression":license_}],"scope":scope,"properties":[{"name":"cipherlint:locked-origin","value":origin}]}
        if digest:
            algo,value=digest;c["hashes"]=[{"alg":algo,"content":value}]
        components.append(c);records.append({"component":key,"license":license_,"scope":scope,"notice_path":path})
    cargo_home=Path(os.environ.get("CARGO_HOME",str(Path.home()/".cargo")))
    for c in inv["crates"]:
        paths=list((cargo_home/"registry/cache").glob("*/"+c["name"]+"-"+c["version"]+".crate"))
        matches=[read(p) for p in paths if sha(read(p))==c["sha256"]]
        need(bool(matches),"missing_verified_crate")
        prefix="cargo/"+c["name"]+"-"+c["version"]
        notices(matches[0],prefix,data)
        component(c["name"],c["version"],"cargo",c["license"],("SHA-256",c["sha256"]),"required",c["archive"],"licenses/"+prefix+"/")
    runtime={"node_modules/react","node_modules/react-dom","node_modules/scheduler"}
    for n in inv["npm_packages"]:
        name=n["path"].split("node_modules/")[-1];version=n["version"];integrity=n["integrity"];prefix="npm/"+name.replace("/","-")+"-"+version
        need(integrity.startswith("sha512-"),"unsupported_integrity")
        if n["path"] in runtime:
            raw=fetch(n["source"],integrity,"sha512");notices(raw,prefix,data)
        component(name,version,"npm",n["license"],("SHA-512",base64.b64decode(integrity[7:],validate=True).hex()),"required" if n["path"] in runtime else "optional",n["source"],"licenses/"+prefix+"/" if n["path"] in runtime else None)
    std=inv["rust"]["components"]["rust-std"]
    raw=fetch(std["url"],std["sha256"]);notices(raw,"rust-std",data)
    component("rust-std",inv["rust"]["version"],"toolchain",std["license"],("SHA-256",std["sha256"]),"required",std["url"],"licenses/rust-std/")
    data["sbom.cdx.json"]=wire({"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","bom-ref":"cipherlint","name":"CipherLint","version":"0.1.0","licenses":[{"expression":"Apache-2.0"}]}},"components":sorted(components,key=lambda c:c["bom-ref"])})
    data["THIRD_PARTY_NOTICES.json"]=wire({"schema_version":1,"scope":"conservative locked inventory; optional npm build/platform packages not distributed; runtime requires host Node/glibc/coreutils; crate texts include build-only crates","components":sorted(records,key=lambda c:c["component"])})
    return len(components)
@contextlib.contextmanager
def fresh_target():
    parent=ROOT/"target"
    parent.mkdir(exist_ok=True)
    need(parent.resolve(strict=True)==parent,"unsafe_target")
    target=parent/"c31-fresh-build"
    target.mkdir(mode=0o700) # refuse any pre-existing path, including stale build
    try:yield target
    finally:shutil.rmtree(target)
def package_bytes():
    clean();commit=git("rev-parse","HEAD");tree=git("rev-parse","HEAD^{tree}")
    source=run(["/usr/bin/python3","-I","-B","scripts/source_identity.py"]).decode().strip()
    inv=decode(read(ROOT/"docs/engineering/toolchain-lock.json"))
    run(["/usr/bin/python3","-I","-B","scripts/verify-active-lock.py"])
    run(["node","scripts/verify-resources.mjs"])
    need(run(["node","--version"]).decode().strip()=="v24.19.0","node_mismatch")
    npm=["node",os.environ["C31_NPM_CLI"]] if os.environ.get("C31_NPM_CLI") else ["npm"]
    need(run([*npm,"--version"]).decode().strip()=="11.9.0","npm_mismatch")
    rust=run(["rustup","run","1.99.1","rustc","--version"]).decode().strip()
    need(rust.startswith("rustc 1.99.1 "),"rust_mismatch")
    env=dict(os.environ);env.update({"CARGO_INCREMENTAL":"0","LANG":"C.UTF-8","LC_ALL":"C.UTF-8","TZ":"UTC","SOURCE_DATE_EPOCH":git("show","-s","--format=%ct","HEAD"),"ZERO_AR_DATE":"1"})
    with fresh_target() as target,tempfile.TemporaryDirectory(prefix="c31-build-") as tmp:
        cargo_home=str(Path(os.environ.get("CARGO_HOME",str(Path.home()/".cargo"))).resolve())
        env["RUSTFLAGS"]=" ".join("--remap-path-prefix="+a+"="+b for a,b in [(str(ROOT),"/cipherlint"),(cargo_home,"/cargo")])
        env["CFLAGS"]=" ".join("-ffile-prefix-map="+a+"="+b for a,b in [(str(ROOT),"/cipherlint"),(cargo_home,"/cargo")])
        run(["rustup","run","1.99.1","cargo","build","--release","--locked","--offline","--target",TARGET,"--target-dir",str(target),"-p","cipherlint-cli"],env)
        exe=target/TARGET/"release/cipherlint";binary=read(exe)
        need(binary.startswith(b"\x7fELF"),"invalid_binary")
        minimal={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"}
        need(run([str(exe),"--version"],minimal).strip()==b"cipherlint 0.1.0","invalid_engine_version")
        rule=run([str(exe),"findings-digest"],minimal).decode().strip();need(re.fullmatch("[a-f0-9]{64}",rule),"invalid_rule_digest")
        src=Path(tmp)/SOURCE;run(["node","scripts/package-source.mjs",str(src)])
        # Generated web roadmap JSON is tracked historically. Build in an
        # independent exported tree, never rewrite the committed checkout.
        with tarfile.open(src,"r:gz") as source_tar:
            source_tar.extractall(Path(tmp)/"web-build",filter="data")
        web_root=Path(tmp)/"web-build/CipherLint"
        run([*npm,"ci","--ignore-scripts","--offline","--no-audit","--no-fund"],env,cwd=web_root)
        run([*npm,"run","build"],env,cwd=web_root)
        data={SOURCE:read(src),"target/debug/cipherlint":binary,"dist/local-runtime.json":wire({"schemaVersion":1,"engine":"cipherlint","version":"0.1.0","binarySha256":sha(binary)})}
        for path in ["LICENSE","NOTICE","THIRD_PARTY_NOTICES.md","Cargo.lock","package-lock.json","docs/engineering/toolchain-lock.json","docs/release/ARTIFACTS.md","scripts/start-local.mjs","scripts/serve-web.mjs","scripts/engine-runtime.mjs","scripts/readiness.mjs","apps/web/src/lib/runtime-config.mjs","ops/web/runtime-config.json","ops/web/brand.json"]:
            data[path]=read(ROOT/path)
        for directory,origin in [("dist/web",web_root),("rules",ROOT)]:
            for p in sorted((origin/directory).rglob("*")):
                need(not p.is_symlink(),"unsafe_payload")
                if p.is_file():data[p.relative_to(origin).as_posix()]=read(p)
        for name in ["config.json","safe.py","unsafe.py","invalid.py","expected.json"]:
            data["examples/"+name]=read(ROOT/"tests/fixtures/cipherlint/C26"/name)
        cfg=decode(data["examples/config.json"]);cfg["rule_pack_digest"]=rule;data["examples/config.json"]=wire(cfg)
        count=inventory(data,inv,tmp)
    need(git("rev-parse","HEAD")==commit and git("rev-parse","HEAD^{tree}")==tree,"source_changed");clean()
    manifest={"schema_version":1,"project":"CipherLint","version":"0.1.0","target":TARGET,"scope":"full-local-candidate","source_commit":commit,"source_tree":tree,"source_identity":source,"rule_pack_digest":rule,"binary_sha256":sha(binary),"sbom_components":count,"build":{"rustc":rust,"node":"24.19.0","npm":"11.9.0","source_date_epoch":int(env["SOURCE_DATE_EPOCH"]),"profile":"locked-offline-native-release-and-pinned-web","signed":False},"files":listing(data)}
    data["manifest.json"]=wire(manifest)
    need(sum(map(len,data.values()))<=CAP and all(safe(k) for k in data),"payload_limit")
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w",compression=zipfile.ZIP_STORED,allowZip64=False) as z:
        for k,v in sorted(data.items()):
            i=zipfile.ZipInfo(k,(1980,1,1,0,0,0));i.create_system=3;i.external_attr=(stat.S_IFREG|(0o500 if k=="target/debug/cipherlint" else 0o400))<<16;z.writestr(i,v)
    blob=out.getvalue();need(len(blob)<=CAP,"archive_limit")
    return blob,manifest
def inspect(blob,expected):
    need(re.fullmatch("[a-f0-9]{64}",expected) and sha(blob)==expected,"checksum_mismatch")
    need(len(blob)<=CAP,"archive_limit");data={}
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        items=z.infolist();need(len(items)<=4096 and sum(i.file_size for i in items)<=CAP,"archive_limit")
        for i in items:
            k=i.filename;need(safe(k) and k not in data and i.compress_type==zipfile.ZIP_STORED and not i.flag_bits&1 and stat.S_ISREG(i.external_attr>>16) and i.file_size<=LIMIT,"invalid_archive_member")
            data[k]=z.read(i)
    m=decode(data.pop("manifest.json"))
    need(m["schema_version"]==1 and m["project"]=="CipherLint" and m["scope"]=="full-local-candidate" and m["target"]==TARGET and m["files"]==listing(data),"manifest_mismatch")
    for k in [SOURCE,"target/debug/cipherlint","dist/local-runtime.json","dist/web/index.html","scripts/start-local.mjs","scripts/serve-web.mjs","rules/randomness.yaml","sbom.cdx.json","THIRD_PARTY_NOTICES.json","LICENSE","NOTICE"]:
        need(k in data,"missing_payload")
    need(sha(data["target/debug/cipherlint"])==m["binary_sha256"] and decode(data["dist/local-runtime.json"])["binarySha256"]==m["binary_sha256"],"binary_digest_mismatch")
    bom=decode(data["sbom.cdx.json"]);notes=decode(data["THIRD_PARTY_NOTICES.json"])
    need(bom["bomFormat"]=="CycloneDX" and len(bom["components"])==m["sbom_components"]==len(notes["components"]),"sbom_mismatch")
    for n in notes["components"]:
        if n["notice_path"]:need(any(k.startswith(n["notice_path"]) for k in data),"missing_license_text")
    data["manifest.json"]=wire(m);return m,data
def verify_dir(dest,files):
    private(dest);need(set(p.name for p in dest.iterdir())==set(files),"published_payload_changed")
    for k,b in files.items():
        p=dest/k;s=p.lstat();need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and read(p,CAP)==b,"published_payload_changed")
def publish(dest,blob,checkpoint=lambda _:None):
    private(dest.parent);need(safe(dest.name) and "/" not in dest.name and not dest.name.startswith("."),"unsafe_output_path")
    expected=sha(blob);inspect(blob,expected);files={ARCHIVE:blob,"SHA256SUMS.txt":(expected+"  "+ARCHIVE+"\n").encode()}
    stage=dest.parent/("."+dest.name+".stage")
    lock=dest.parent/("."+dest.name+".lock")
    fd=os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and s.st_mode&0o077==0,"unsafe_lock")
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Failure("writer_busy")
        if stage.exists() or stage.is_symlink():
            private(stage)
            for p in stage.iterdir():
                s=p.lstat();need(p.name in NAMES and stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1,"unexpected_stage_content")
            shutil.rmtree(stage);sync(dest.parent)
        if dest.exists() or dest.is_symlink():
            verify_dir(dest,files);sync(dest.parent);return True
        stage.mkdir(mode=0o700)
        try:
            for k,b in files.items():write(stage/k,b)
            verify_dir(stage,files);sync(stage);checkpoint("staged")
            need(not dest.exists() and not dest.is_symlink(),"output_exists");os.rename(stage,dest);checkpoint("published");sync(dest.parent)
        finally:
            if stage.exists():shutil.rmtree(stage)
        return False
    finally:os.close(fd)
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="command",required=True)
    b=sub.add_parser("build");b.add_argument("--output",required=True,type=Path)
    v=sub.add_parser("verify");v.add_argument("--archive",required=True,type=Path);v.add_argument("--sha256",required=True)
    a=p.parse_args()
    try:
        if a.command=="build":
            private(a.output.parent);blob,m=package_bytes();replay=publish(a.output,blob)
            print(json.dumps({"marker":"C31_FULL_PACKAGE_BUILD","archive_sha256":sha(blob),"binary_sha256":m["binary_sha256"],"source_commit":m["source_commit"],"source_tree":m["source_tree"],"source_identity":m["source_identity"],"sbom_components":m["sbom_components"],"replayed":replay},sort_keys=True))
        else:
            m,_=inspect(read(a.archive,CAP),a.sha256);print(json.dumps({"marker":"C31_FULL_PACKAGE_VERIFIED","source_commit":m["source_commit"],"source_tree":m["source_tree"],"archive_sha256":a.sha256},sort_keys=True))
        return 0
    except (Failure,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,zipfile.BadZipFile,tarfile.TarError) as e:
        code=str(e) if isinstance(e,Failure) else "disk_full" if isinstance(e,OSError) and e.errno in (errno.ENOSPC,errno.EDQUOT) else "invalid_package_or_io"
        print(json.dumps({"kind":"full-package-error","code":code}),file=sys.stderr);return 2
if __name__=="__main__":sys.exit(main())
