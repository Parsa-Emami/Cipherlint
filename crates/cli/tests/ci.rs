// SPDX-License-Identifier: Apache-2.0
use std::{fs,io::Write,path::PathBuf,process::{Command,Stdio},time::{SystemTime,UNIX_EPOCH}};
fn root()->PathBuf{PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()}
fn run(args:&[&str],input:&[u8])->std::process::Output{
 let mut p=Command::new(env!("CARGO_BIN_EXE_cipherlint")).args(args).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
 p.stdin.take().unwrap().write_all(input).unwrap();p.wait_with_output().unwrap()
}
#[test]fn ci_actual_binary_no_token_sarif_and_incomplete(){
 let tmp=std::env::temp_dir().join(format!("c23-ci-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
 fs::create_dir_all(tmp.join("src")).unwrap();
 let digest=run(&["findings-digest"],b"");assert!(digest.status.success());
 let mut cfg:serde_json::Value=serde_json::from_slice(&fs::read(root().join("tests/fixtures/cipherlint/C23/config.json")).unwrap()).unwrap();
 cfg["rule_pack_digest"]=serde_json::json!(String::from_utf8(digest.stdout).unwrap().trim());
 let cfg=serde_json::to_vec(&cfg).unwrap();let path=tmp.to_str().unwrap();let args=["check-findings","--config","-","--root",path,"--format","sarif"];
 fs::write(tmp.join("src/a.py"),"import requests\nrequests.get(url, verify=False)\n").unwrap();
 let a=run(&args,&cfg);assert_eq!(a.status.code(),Some(0));let v:serde_json::Value=serde_json::from_slice(&a.stdout).unwrap();assert_eq!(v["runs"][0]["results"].as_array().unwrap().len(),1);assert_eq!(run(&args,&cfg).stdout,a.stdout);
 fs::write(tmp.join("src/b.py"),"def broken(:\n").unwrap();let b=run(&args,&cfg);assert_eq!(b.status.code(),Some(3));let v:serde_json::Value=serde_json::from_slice(&b.stdout).unwrap();assert_eq!(v["runs"][0]["invocations"][0]["executionSuccessful"],false);
 fs::remove_dir_all(tmp).unwrap();
}
