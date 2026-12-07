#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Actual separate runner native package acceptance, using only downloaded artifact."""
import argparse, hashlib, importlib.util, json, os, shutil, signal, stat, subprocess, sys, tempfile, zipfile
from pathlib import Path
ENV={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C.UTF-8"}
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(args,wire=None,cwd=None):
    return subprocess.run([str(x) for x in args],input=wire,stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=cwd,env=ENV,timeout=30)
def good(p):
    assert p.returncode==0,(p.returncode,p.stderr.decode(errors="replace"));return json.loads(p.stdout)
def bad(p,code):
    assert p.returncode==2 and not p.stdout,(p.returncode,p.stdout,p.stderr)
    assert json.loads(p.stderr)["code"]==code,p.stderr
def main(a):
    archive=a.archive.resolve(strict=True);installer=a.installer.resolve(strict=True)
    assert sha(archive)==a.sha256
    with tempfile.TemporaryDirectory(prefix="c26-consumer-") as t:
        root=Path(t);prefix=root/"install";prefix.mkdir(mode=0o700);work=root/"work";work.mkdir();(work/"src").mkdir()
        cmd=[sys.executable,"-I","-B",installer,"install","--archive",archive,"--sha256",a.sha256,"--prefix",prefix]
        bad(run([*cmd[:-3],"0"*64,*cmd[-2:]],cwd=work),"checksum_mismatch")
        assert not list(prefix.iterdir())
        unexpected=prefix/".cipherlint-stage";unexpected.mkdir(mode=0o700);precious=unexpected/"user-data.txt";precious.write_bytes(b"preserve")
        bad(run(cmd,cwd=work),"unexpected_stage_content");assert precious.read_bytes()==b"preserve";precious.unlink();unexpected.rmdir()
        # Kill the actual installer inside the transaction; no fake successful checkpoint.
        crash="""import importlib.util,sys,os,signal
from pathlib import Path
spec=importlib.util.spec_from_file_location('native',sys.argv[1]);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
m.install(Path(sys.argv[2]),sys.argv[3],Path(sys.argv[4]),lambda p:os.kill(os.getpid(),signal.SIGKILL) if p==sys.argv[5] else None)
"""
        def interrupt(where,p):return run([sys.executable,"-I","-B","-c",crash,installer,archive,a.sha256,p,where],cwd=work)
        dest=prefix/("cipherlint-0.1.0-"+a.sha256)
        p=interrupt("staged",prefix);assert p.returncode==-signal.SIGKILL and not dest.exists() and (prefix/".cipherlint-stage").is_dir() and not p.stdout
        first=good(run(cmd,cwd=work));assert first["replayed"] is False and Path(first["install_dir"])==dest
        assert not (prefix/".cipherlint-stage").exists()
        assert first["source_commit"]==a.commit and first["source_tree"]==a.tree and first["binary_sha256"]==a.binary_sha256 and first["rule_pack_digest"]==a.rule_digest and first["scanner_ready"] is False
        assert sha(dest/"bin/cipherlint")==a.binary_sha256
        # Simulate lost acknowledgement after atomic publication in a second prefix.
        second=root/"ack";second.mkdir(mode=0o700);p=interrupt("published",second)
        assert p.returncode==-signal.SIGKILL and not p.stdout
        ack=good(run([*cmd[:-1],second],cwd=work));assert ack["replayed"] is True
        replay=good(run(cmd,cwd=work));assert replay=={**first,"replayed":True}
        assert len(list(prefix.glob("cipherlint-*")))==1
        # Refuse lock contention without retries and never modify a published tree.
        import fcntl
        with (prefix/".cipherlint-install.lock").open("rb") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);bad(run(cmd,cwd=work),"installer_busy")
        before={p.relative_to(dest).as_posix():sha(p) for p in dest.rglob("*") if p.is_file()}
        # Construct malicious archive variants with valid outer digests, to exercise inner validation.
        for name in ["../escape.py","bin/cipherlint"]:
            tampered=root/"tampered.zip";shutil.copyfile(archive,tampered)
            with zipfile.ZipFile(tampered,"a") as z:z.writestr(name,b"synthetic")
            bad(run([*cmd[:6],tampered,"--sha256",sha(tampered),"--prefix",prefix],cwd=work),"invalid_archive_members")
            tampered.unlink()
        # Corrupt a regular rule payload but retain original manifest.
        tampered=root/"payload.zip"
        with zipfile.ZipFile(archive) as src,zipfile.ZipFile(tampered,"w") as dst:
            for info in src.infolist():dst.writestr(info,b"{}" if info.filename=="rules/tls.yaml" else src.read(info))
        bad(run([*cmd[:6],tampered,"--sha256",sha(tampered),"--prefix",prefix],cwd=work),"payload_checksum_mismatch")
        link=root/"link";link.symlink_to(prefix,target_is_directory=True);bad(run([*cmd[:-1],link],cwd=work),"unsafe_install_path")
        exe=dest/"bin/cipherlint"
        diagnostic=good(run([exe,"diagnose"],cwd=work));assert diagnostic["status"]=="ready" and diagnostic["grammars"] is True and diagnostic["hash_provider"] is True and diagnostic["resource_limits"] is True and diagnostic["scanner_ready"] is False
        absent=run([exe,"diagnose","--store",work/"absent"],cwd=work);assert absent.returncode==3 and json.loads(absent.stdout)["status"]=="not_ready" and not (work/"absent").exists()
        print("C29_NATIVE_DIAGNOSTICS_PASS")
        assert run([exe,"--version"],cwd=work).stdout==b"cipherlint 0.1.0\n"
        assert run([exe,"findings-digest"],cwd=work).stdout.decode().strip()==a.rule_digest
        cfg=(dest/"examples/config.json").read_bytes();expected=json.loads((dest/"examples/expected.json").read_bytes())
        assert json.loads(cfg)["rule_pack_digest"]==a.rule_digest
        for name in ["unsafe","safe","invalid"]:
            (work/"src/sample.py").write_bytes((dest/"examples"/(name+".py")).read_bytes())
            args=[exe,"check-findings","--config","-","--root",work];p=run(args,cfg,work);e=expected[name]
            assert p.returncode==e["exit"],(name,p.stderr,p.stdout)
            v=json.loads(p.stdout);assert v["status"]==e["status"] and v["digest"]==a.rule_digest and v["scan_performed"] is False
            assert sorted(f["rule_id"] for f in v["findings"])==e["rules"]
            assert run(args,cfg,work).stdout==p.stdout
            if name=="unsafe":a.report.write_bytes(p.stdout)
        marker=work/"executed";(work/"src/sample.py").write_text("open("+json.dumps(str(marker))+", 'w').write('unsafe')\n")
        run([exe,"check-findings","--config","-","--root",work],cfg,work);assert not marker.exists()
        wrong=json.loads(cfg);wrong["rule_pack_digest"]="0"*64
        p=run([exe,"check-findings","--config","-","--root",work],json.dumps(wrong).encode(),work);assert p.returncode==2
        # Real ENOSPC on dedicated mounted tmpfs; no visible install or prior mutation.
        disk=a.disk.resolve(strict=True);assert os.path.ismount(disk)
        disk.chmod(0o700);v=os.statvfs(disk);available=v.f_bavail*v.f_frsize
        filler=disk/"filler"
        with filler.open("wb") as f:os.posix_fallocate(f.fileno(),0,available-16384)
        try:
            bad(run([*cmd[:-1],disk],cwd=work),"disk_full")
            assert not list(disk.glob("cipherlint-*"))
        finally:filler.unlink()
        assert before=={p.relative_to(dest).as_posix():sha(p) for p in dest.rglob("*") if p.is_file()}
        # Explicit tampered installed payload rejection (separate prefix).
        prior=Path(ack["install_dir"])/"rules/tls.yaml";prior.chmod(0o600);prior.write_bytes(b"{}");prior.chmod(0o400)
        bad(run([*cmd[:-1],second],cwd=work),"installed_payload_changed")
        print(json.dumps({"marker":"C26_NATIVE_ACCEPTANCE","source_commit":a.commit,"source_tree":a.tree,
          "archive_sha256":a.sha256,"binary_sha256":a.binary_sha256,"rule_pack_digest":a.rule_digest,
          "fixtures":["unsafe","safe","invalid"],"staged_kill":True,"lost_ack":True,"replay":True,"real_enospc":True,
          "tamper_rejected":True,"unknown_stage_preserved":True,"no_source_execution":True,"report_sha256":sha(a.report),"scanner_ready":False,
          "python":sys.version.split()[0],"platform":os.uname().machine},sort_keys=True))
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for n in ["archive","installer","disk","report"]:p.add_argument("--"+n,type=Path,required=True)
    for n in ["sha256","commit","tree","binary-sha256","rule-digest"]:p.add_argument("--"+n,required=True)
    main(p.parse_args())
