#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
import errno, importlib.util, os, signal, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("install_release",ROOT/"scripts/install-release.py")
i=importlib.util.module_from_spec(spec);spec.loader.exec_module(i)
root,archive,evidence,signature,key,disk=map(Path,sys.argv[1:])
def kill_at(at):
    pid=os.fork()
    if pid==0:
        try:
            i.install(root,archive,evidence,signature,key,lambda s:os.kill(os.getpid(),signal.SIGKILL) if s==at else None)
            os._exit(80)
        except BaseException:os._exit(81)
    _,status=os.waitpid(pid,0)
    assert os.WIFSIGNALED(status) and os.WTERMSIG(status)==signal.SIGKILL
before=i.load(root)
assert before["floor"]==3
# Exercise a normal permissive process umask: every nested payload directory
# must nevertheless be private; never relax the installation check.
os.umask(0o022)
fd=i.locked(root)
try:
    try:i.install(root,archive,evidence,signature,key)
    except i.pkg.Failure as e:assert str(e)=="writer_busy"
    else:raise AssertionError("concurrent writer admitted")
finally:os.close(fd)
assert i.load(root)==before
kill_at("staged");assert i.load(root)==before
kill_at("generation_published");assert i.load(root)==before
# The already-published generation is revalidated before completing authority.
kill_at("authority_published");assert i.load(root)["floor"]==4
try:i.install(root,archive,evidence,signature,key)
except i.pkg.Failure as e:assert str(e)=="stale_or_replayed_revision"
else:raise AssertionError("replay accepted")
small=disk/"c35-authority";i.initialize(small,before["signer"])
try:i.install(small,archive,evidence,signature,key)
except OSError as e:assert e.errno in (errno.ENOSPC,errno.EDQUOT)
else:raise AssertionError("actual disk exhaustion required")
assert i.load(small)["floor"]==0 and i.load(root)["floor"]==4
# An installed payload modified after acceptance must never be reported healthy.
p=root/"release-4"/"payload"/"target/debug/cipherlint"
p.chmod(0o700)
try:
    try:i.load(root)
    except i.pkg.Failure as e:assert str(e)=="installed_payload_changed"
    else:raise AssertionError("tampered installation accepted")
finally:p.chmod(0o500)
assert i.load(root)["floor"]==4
payload=root/"release-4"/"payload"
assert all(p.stat().st_mode&0o777==0o700 for p in payload.rglob("*") if p.is_dir())
extra=payload/"unexpected-empty";extra.mkdir(mode=0o700)
try:
    try:i.load(root)
    except i.pkg.Failure as e:assert str(e)=="unexpected_payload_directory"
    else:raise AssertionError("unknown payload directory accepted")
finally:extra.rmdir()
assert i.load(root)["floor"]==4
print("C35_INSTALLER_RECOVERY_PASS actual_SIGKILL_staged_generation_authority actual_ENOSPC replay_rejected payload_tamper_rejected private_nested_dirs writer_lock unknown_directory_rejected")
