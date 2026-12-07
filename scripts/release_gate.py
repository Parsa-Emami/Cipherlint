#!/usr/bin/env python3
"""C39 historical source and evidence gate; no publication side effects."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from verify_ci_source import git, tree_files, source_identity, verify, IntegrityError, safe_path
from plan import valid_review, REVIEW_GATES

ROOT = Path(__file__).resolve().parents[1]
IDS = [f"C{i:02}" for i in range(1, 39)]
HEX = re.compile(r"[0-9a-f]{64}")
OID = re.compile(r"[0-9a-f]{40}")
REPO = "https://github.com/Parsa-Emami/Cipherlint.git"

class GateError(ValueError):
    pass

def require(ok, reason):
    if not ok:
        raise GateError(reason)

def read(root, path):
    require(safe_path(path), "unsafe_path")
    p = root / path
    require(p.is_file() and not p.is_symlink(), "missing_evidence:" + path)
    def unique(pairs):
        result = {}
        for k, v in pairs:
            require(k not in result, "duplicate_json_key:" + k)
            result[k] = v
        return result
    return json.loads(p.read_text(encoding="utf-8"), object_pairs_hook=unique)

def historical(root, commit, head, fetch_missing=False):
    require(isinstance(commit, str) and OID.fullmatch(commit), "invalid_tested_commit")
    def exists():
        return subprocess.run(["git", "cat-file", "-e", commit+"^{commit}"], cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15).returncode == 0
    if not exists() and fetch_missing:
        # Exact immutable SHA only; no arbitrary URL, branch, checkout or code execution.
        subprocess.run(["git", "fetch", "--no-tags", "--no-recurse-submodules", REPO, commit], cwd=root, check=True, timeout=90, stdout=subprocess.DEVNULL)
    require(exists(), "historical_commit_unavailable:" + commit)
    parents = git(root, "show", "-s", "--format=%P", commit).decode().split()
    def ancestor(oid):
        return subprocess.run(["git","merge-base","--is-ancestor",oid,head],cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15).returncode==0
    # PR CI can test a synthetic merge object not itself in main; both
    # parents must have entered the selected candidate history.
    require(ancestor(commit) or (len(parents)==2 and all(ancestor(p) for p in parents)), "unrelated_tested_commit:" + commit)
    return git(root,"rev-parse",commit+"^{tree}").decode().strip(), tree_files(root,commit)

def check_phase(root, state, proof, head, fetch_missing=False):
    id = state["id"]
    require(state.get("status") == "verified", "unverified_phase:" + id)
    require(proof.get("commit_id")==id and proof.get("project")=="CipherLint" and proof.get("passed") is True and proof.get("planning_template") is False, "invalid_evidence:" + id)
    require(state.get("evidence")==["docs/evidence/"+id+".json"] or "docs/evidence/"+id+".json" in state.get("evidence",[]), "canonical_evidence_missing:" + id)
    require(re.fullmatch(r"sha256:[0-9a-f]{64}",state.get("source_identity") or "") and proof.get("source_identity")==state["source_identity"], "source_identity_mismatch:" + id)
    require(isinstance(proof.get("tools"),dict) and bool(proof["tools"]) and isinstance(proof.get("results"),dict) and bool(proof["results"]), "missing_observed_results:" + id)
    commands=proof.get("commands")
    require(isinstance(commands,list) and commands and all(isinstance(c,dict) and type(c.get("exit_code")) is int and c["exit_code"]==0 and isinstance(c.get("command"),str) and c["command"].strip() and isinstance(c.get("output"),str) and c["output"].strip() for c in commands), "invalid_commands:" + id)
    require(proof.get("fixture_license")=="Apache-2.0", "unapproved_fixture_license:" + id)
    hashes=proof.get("fixture_sha256")
    require(isinstance(hashes,dict) and hashes, "missing_fixture_hashes:" + id)
    tree, files=historical(root,proof.get("tested_commit"),head,fetch_missing)
    require(tree==proof.get("tested_tree"), "wrong_tested_tree:" + id)
    require(source_identity(files)==state["source_identity"], "wrong_historical_source:" + id)
    for name, digest in hashes.items():
        # C01 recorded basename-only fixture identities; normalize that
        # historical representation, not the digest or source.
        path="tests/fixtures/cipherlint/C01/"+name if id=="C01" and "/" not in name else name
        require(safe_path(path) and path in files and isinstance(digest,str) and HEX.fullmatch(digest) and files[path]["sha256"]==digest, "wrong_fixture:" + id + ":" + path)
    if id in REVIEW_GATES:
        review=read(root,"docs/reviews/"+id+".json")
        require(valid_review(review,state,proof), "invalid_cumulative_review:" + id)
    return {"phase":id,"tested_commit":proof["tested_commit"],"tested_tree":tree,"source_identity":state["source_identity"],"fixtures":len(hashes),"successful_commands":len(commands),"evidence_sha256":hashlib.sha256((root/"docs/evidence"/(id+".json")).read_bytes()).hexdigest()}

def workflow_ok(w):
    require(isinstance(w,dict) and all(w.get(k) is True for k in ["baseline_revalidated","negative_uat","no_source_execution","no_browser_upload","storage_restart_restore"]),"incomplete_clone_workflow")
    expected=[("PY-UNSAFE-RNG",1,"complete",1),("PY-SAFE-RNG",0,"complete",0),("PHP-UNSAFE-RNG",1,"complete",1),("PHP-SAFE-RNG",0,"complete",0),("PY-INVALID-SYNTAX",3,"failed",0)]
    require([(x.get("id"),x.get("exit"),x.get("status"),x.get("findings")) for x in w.get("fixtures",[])]==expected,"wrong_scan_outcomes")
    require(all(HEX.fullmatch(w.get(k,"")) for k in ["restored_sha256","sarif_sha256","stable_sha256"]),"missing_clone_digests")

def capabilities(proofs):
    r=lambda id:proofs[id]["results"]
    require(r("C02").get("official_archive_digest_check_passed") is True and r("C02").get("exact_npm_ci_passed") is True,"resource_proof_missing")
    require(r("C30").get("local_core_ready") is True,"core_not_ready")
    workflow_ok(r("C30")["clone"]["workflow"])
    p=r("C31")
    require(all(p.get(k) is True for k in ["actual_scan_storage","identical_independent_builds","published_sigkill_lost_ack","real_enospc","replay","source_not_executed","staged_sigkill","packaged_browser"]) and p.get("sbom_components",0)>0 and p.get("license_files",0)>0 and HEX.fullmatch(p.get("archive_sha256","")) and HEX.fullmatch(p.get("binary_sha256","")),"full_package_proof_missing")
    require(r("C32").get("actual_network_restart") is True and r("C32").get("actual_non_loopback_denial") is True and r("C33").get("actual_provider_outage_browser") is True,"security_boundary_proof_missing")
    require(r("C34").get("private_reporting",{}).get("enabled") is True,"private_reporting_not_confirmed")
    s=r("C35");u=s["signed_upgrade_rollback"]
    require(u.get("newer_report_preserved") is True and u.get("distinct_source_packages") is True and u.get("revision_floor",0)>=4 and s.get("actual_ed25519_preflight") is True and "actual_SIGKILL" in s.get("installer_recovery_marker","") and "actual_ENOSPC" in s.get("installer_recovery_marker",""),"signed_recovery_proof_missing")
    independent=r("C36")["independent"]
    require(independent.get("independent_fresh_runner") is True and independent.get("tools",{}).get("npm")=="11.9.0","independent_onboarding_missing")
    workflow_ok(independent["workflow"])
    b=r("C37")
    require(b["cold_pinned_clone"].get("actual_npm")=="11.9.0" and b["warm_pinned_clone"].get("actual_npm")=="11.9.0" and b.get("fragmented_child_actual") is True and b.get("actual_provider_failure") is True,"blocker_regression_missing")
    workflow_ok(b["cold_pinned_clone"]["workflow"]);workflow_ok(b["warm_pinned_clone"]["workflow"])
    q=r("C38")
    require(all(q.get(k) is True for k in ["actual_enospc","no_source_execution","no_browser_upload","actual_sigkill","lost_ack","logical_quota"]),"privacy_recovery_proof_missing")
    expected=[("staged",1),("blob_published",1),("manifest_staged",1),("manifest_published",2),("lost_ack",2)]
    observed=q.get("transaction_boundaries",[])
    require([(x.get("phase"),x.get("observed_generation")) for x in observed]==expected and all(x.get("final_generation")==2 and x.get("no_duplicate") is True for x in observed),"wrong_recovery_generation")
    require(q.get("quota_markers")==["C38_LOGICAL_QUOTA_PASS kind=records count=128 bytes_per_record=1","C38_LOGICAL_QUOTA_PASS kind=bytes count=16 bytes_per_record=1048576"],"missing_actual_quota_markers")
    require(q.get("signed_upgrade_rollback",{}).get("distinct_engine_binaries") is True and q.get("signed_upgrade_rollback",{}).get("newer_report_preserved") is True,"different_engine_recovery_missing")
    workflow_ok(q["actual_reference_workflow"])
    return {"core_clone":True,"full_package":True,"resource_licenses":True,"supported_local_security":True,"signed_recovery":True,"independent_onboarding":True,"blocker_regressions":True,"privacy_recovery":True}

def audit(root, fetch_missing=False):
    progress=read(root,"plans/progress.json")
    gates=read(root,"plans/release-gates.json")
    require(gates.get("release_prerequisites")==IDS and gates.get("core_ready") is True,"release_prerequisites_or_core_invalid")
    states=progress.get("commits",[])
    require([x.get("id") for x in states]==[f"C{i:02}" for i in range(1,41)],"progress_order_invalid")
    missing=[s["id"] for s in states[:38] if s.get("status")!="verified"]
    require(not missing,"unverified_phases:"+",".join(missing))
    current=verify(root)
    head=current["commit"]
    proofs={};records=[];errors=[]
    for state in states[:38]:
        id=state["id"]
        try:
            p=read(root,"docs/evidence/"+id+".json")
            records.append(check_phase(root,state,p,head,fetch_missing));proofs[id]=p
        except (GateError,IntegrityError,OSError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError) as e:
            errors.append(id+": "+str(e))
    require(not errors,"historical_evidence_failures: "+" | ".join(errors))
    claims=capabilities(proofs)
    lock=read(root,"docs/engineering/toolchain-lock.json")
    require(lock.get("project")=="CipherLint","resource_lock_identity")
    # C02 pins its probe lock, not the expanded active Rust workspace.
    require(lock.get("cargo_lock_sha256")==hashlib.sha256((root/"tools/c02-probe/Cargo.lock").read_bytes()).hexdigest(),"probe_lock_digest_mismatch")
    require(lock.get("npm_lock_sha256")==hashlib.sha256((root/"package-lock.json").read_bytes()).hexdigest(),"active_lock_digest_mismatch:package-lock.json")
    require(gates.get("c39_gate",{}).get("active_cargo_lock_sha256")==hashlib.sha256((root/"Cargo.lock").read_bytes()).hexdigest(),"active_lock_digest_mismatch:Cargo.lock")
    active=subprocess.run([sys.executable,"-B",str(root/"scripts/verify-active-lock.py")],cwd=root,capture_output=True,text=True,timeout=30)
    require(active.returncode==0 and active.stdout.startswith("C15_ACTIVE_LOCK_VERIFIED "),"active_dependency_inventory_mismatch")
    # The resource CI performs actual upstream archive and license validation.
    # Here require the actual audited inventory and its associated lock bytes.
    return {"schema_version":1,"status":"historical_prerequisites_passed","passed":True,"project":"CipherLint","current_commit":head,"current_tree":current["git_tree"],"current_source_identity":current["current_source_identity"],"verified_phases":len(records),"records":records,"capabilities":claims,"publication_authorized":False,"current_runtime_certified_by_this_command":False,"scope":"Historical source-bound evidence and active lock identity only; current C39 full runtime/package CI and C40 review/publication remain separate."}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--fetch-missing",action="store_true");args=p.parse_args()
    try:
        print(json.dumps(audit(ROOT,args.fetch_missing),sort_keys=True));return 0
    except (GateError,IntegrityError,OSError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError) as e:
        print(json.dumps({"schema_version":1,"status":"blocked","passed":False,"reason":str(e),"publication_authorized":False}),file=sys.stderr);return 2
if __name__=="__main__":sys.exit(main())
