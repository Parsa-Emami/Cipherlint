#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
import argparse, errno, importlib.util, json, os, shutil, signal, subprocess, tempfile, zipfile, io, tarfile, tomllib
from collections import Counter
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("package_full",ROOT/"scripts/package-full.py")
pkg=importlib.util.module_from_spec(spec);spec.loader.exec_module(pkg)
def need(v,msg):
    if not v:raise AssertionError(msg)
def reject(fn,code):
    try:fn()
    except pkg.Failure as e:need(str(e)==code,str(e));return
    raise AssertionError("unexpected success: "+code)
def killed(dest,blob,at):
    pid=os.fork()
    if pid==0:
        try:
            pkg.publish(dest,blob,lambda s:os.kill(os.getpid(),signal.SIGKILL) if s==at else None)
            os._exit(80)
        except BaseException:os._exit(81)
    _,status=os.waitpid(pid,0);need(os.WIFSIGNALED(status) and os.WTERMSIG(status)==signal.SIGKILL,"missing actual SIGKILL")
def call(exe,args,wire=b""):
    return subprocess.run([str(exe),*args],input=wire,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20,env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"})
def verify_inventory(manifest, data, root):
    cargo = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))["package"]
    npm = json.loads((root / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    rust = tomllib.loads((root / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"]
    expected = Counter(("cargo", p["name"], p["version"]) for p in cargo if p.get("source"))
    expected.update(("npm", path.rsplit("node_modules/", 1)[-1], p["version"])
                    for path, p in npm.items() if path)
    expected.update([("toolchain", "rust-std", rust["channel"])])
    components = json.loads(data["sbom.cdx.json"])["components"]
    actual = Counter()
    for component in components:
        name, version = component["name"], component["version"]
        kind = component["bom-ref"].partition(":")[0]
        need(component["bom-ref"] == f"{kind}:{name}@{version}", "sbom_identity_mismatch")
        actual[kind, name, version] += 1
    need(manifest["sbom_components"] == expected.total(), "sbom_count_mismatch")
    need(actual == expected,
         f"sbom_lock_mismatch: missing={dict(expected - actual)!r}, unexpected={dict(actual - expected)!r}")
    notices = Counter(item["component"] for item in json.loads(data["THIRD_PARTY_NOTICES.json"])["components"])
    refs = Counter({f"{kind}:{name}@{version}": count for (kind, name, version), count in expected.items()})
    need(notices == refs, "notices_lock_mismatch")
def main(a):
    blob=pkg.read(a.archive,pkg.CAP);digest=pkg.sha(blob);need(digest==a.sha256,"untrusted archive");need(blob==pkg.read(a.second,pkg.CAP),"nonreproducible_full_archive")
    m,data=pkg.inspect(blob,digest);expected=json.loads((ROOT/"tests/fixtures/cipherlint/C31/expected.json").read_text())
    need(m["source_commit"] == a.commit, "source_commit_mismatch")
    need(m["source_tree"] == a.tree, "source_tree_mismatch")
    verify_inventory(m, data, ROOT)
    reject(lambda:pkg.inspect(blob+b"bad",digest),"checksum_mismatch")
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        altered=io.BytesIO()
        with zipfile.ZipFile(altered,"w") as out:
            for i in z.infolist():out.writestr(i,z.read(i))
            out.writestr("../outside",b"bad")
    bad=altered.getvalue();reject(lambda:pkg.inspect(bad,pkg.sha(bad)),"invalid_archive_member")
    with tempfile.TemporaryDirectory(prefix="c31-recovery-") as temp:
        t=Path(temp);prior=t/"prior";need(pkg.publish(prior,blob) is False,"prior publish");before=pkg.read(prior/pkg.ARCHIVE,pkg.CAP)
        staged=t/"staged";killed(staged,blob,"staged");need(not staged.exists(),"partial authoritative output")
        need(pkg.publish(staged,blob) is False,"staged recovery");need(pkg.publish(staged,blob) is True,"exact replay")
        published=t/"published";killed(published,blob,"published");need(pkg.publish(published,blob) is True,"lost ACK replay")
        need(pkg.read(prior/pkg.ARCHIVE,pkg.CAP)==before,"prior bytes changed")
        unknown=t/".unexpected.stage";unknown.mkdir(mode=0o700);(unknown/"operator-data").write_text("preserve")
        reject(lambda:pkg.publish(t/"unexpected",blob),"unexpected_stage_content");need((unknown/"operator-data").read_text()=="preserve","unknown data removed")
        disk=a.disk/"candidate"
        try:pkg.publish(disk,blob)
        except OSError as e:need(e.errno in (errno.ENOSPC,errno.EDQUOT),"wrong disk failure")
        else:raise AssertionError("actual disk failure required")
        need(not disk.exists() and pkg.read(prior/pkg.ARCHIVE,pkg.CAP)==before,"disk failure changed authority")
    a.extract.mkdir(mode=0o700)
    for name,b in data.items():
        p=a.extract/name;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);pkg.write(p,b,0o500 if name=="target/debug/cipherlint" else 0o400)
    with tarfile.open(fileobj=io.BytesIO(data[pkg.SOURCE]),mode="r:gz") as t:
        names=set(t.getnames());need(all("CipherLint/"+p in names for p in ["Cargo.lock","package-lock.json","scripts/package.sh","crates/cli/src/main.rs","apps/web/src/main.tsx"]),"source recipe missing")
    exe=a.extract/"target/debug/cipherlint";need(call(exe,["--version"]).stdout==b"cipherlint 0.1.0\n","engine version")
    need(call(exe,["findings-digest"]).stdout.decode().strip()==m["rule_pack_digest"],"rule digest")
    with tempfile.TemporaryDirectory(prefix="c31-source-") as temp:
        work=Path(temp);(work/"src").mkdir();f=work/"src/case.py";cfg=data["examples/config.json"];report=None
        for name,key in [("unsafe.py","unsafe_exit"),("safe.py","safe_exit"),("invalid.py","invalid_exit")]:
            f.write_bytes(data["examples/"+name]);r=call(exe,["scan","--config","-","--root",temp],cfg)
            need(r.returncode==expected[key],r.stderr.decode());v=json.loads(r.stdout)
            if name=="unsafe.py":need(len(v["findings"])==1,"unsafe finding missing");report=r.stdout
            else:need(not v["findings"],"unexpected finding")
        marker=work/"executed";f.write_text("open("+json.dumps(str(marker))+", 'w').write('unsafe')\n")
        call(exe,["scan","--config","-","--root",temp],cfg);need(not marker.exists(),"source executed")
        store=work/"store";need(call(exe,["storage","put",str(store),"c31-op","c31-report"],report).returncode==0,"report put")
        need(call(exe,["storage","get",str(store),"c31-report"]).stdout==report,"report restore");a.report.write_bytes(report)
    # The prior source is the fixed C33 accepted main, not a modified ZIP.
    prior_commit="ddb76e4c80b37fc11df379b5386efc0aba05213d"
    with tempfile.TemporaryDirectory(prefix="c35-prior-") as tmp:
        parent=Path(tmp);checkout=parent/"prior-source";out=parent/"prior-package"
        subprocess.run(["git","worktree","add","--detach",str(checkout),prior_commit],cwd=ROOT,check=True,timeout=60)
        try:
            prior_tree=subprocess.check_output(["git","rev-parse","HEAD^{tree}"],cwd=checkout,text=True).strip()
            # Fetch the historical, immutable lock before its offline build. The
            # active candidate cache can have different patch versions. Cargo
            # verifies locked archives; package-full also checks the prior
            # committed license/digest inventory. This is rollback test input
            # only, never part of the new release's resource inventory.
            subprocess.run(["cargo","+1.99.1","fetch","--locked","--target","x86_64-unknown-linux-gnu"],cwd=checkout,check=True,timeout=600)
            # Warm the same npm cache with the exact historical lock, without
            # changing the detached worktree or running dependency scripts.
            prior_npm=parent/"prior-npm-input"
            prior_npm.mkdir()
            for name in ("package.json","package-lock.json"):
                shutil.copyfile(checkout/name,prior_npm/name)
            npm=["node",os.environ["C31_NPM_CLI"]] if os.environ.get("C31_NPM_CLI") else ["npm"]
            subprocess.run([*npm,"ci","--ignore-scripts","--no-audit","--no-fund"],cwd=prior_npm,check=True,timeout=600)
            subprocess.run(["sh","scripts/package.sh","build","--output",str(out)],cwd=checkout,check=True,timeout=900)
            subprocess.run(["node",str(ROOT/"tests/release/signed-install.mjs"),str(a.archive),a.commit,a.tree,str(a.report),str(out/pkg.ARCHIVE),prior_commit,prior_tree,str(a.disk)],cwd=ROOT,check=True,timeout=600)
        finally:
            subprocess.run(["git","worktree","remove","--force",str(checkout)],cwd=ROOT,check=True,timeout=60)
    print("C31_PACKAGE_ACCEPTANCE_PASS "+json.dumps({"archive_sha256":digest,"source_commit":m["source_commit"],"source_tree":m["source_tree"],"source_identity":m["source_identity"],"binary_sha256":m["binary_sha256"],"sbom_components":m["sbom_components"],"license_files":sum(k.startswith("licenses/") for k in data),"identical_independent_builds":True,"staged_sigkill":True,"published_sigkill_lost_ack":True,"real_enospc":True,"replay":True,"source_not_executed":True,"actual_scan_storage":True},sort_keys=True))
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ["archive","second","disk","extract","report"]:p.add_argument("--"+k,type=Path,required=True)
    for k in ["sha256","commit","tree"]:p.add_argument("--"+k,required=True)
    main(p.parse_args())
