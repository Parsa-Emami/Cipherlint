// SPDX-License-Identifier: Apache-2.0
use std::{io::Write,process::{Command,Stdio,Output},path::PathBuf,fs,time::{Instant,Duration},thread};
use serde_json::Value;
const CONFIG:&[u8]=include_bytes!("../../../tests/fixtures/cipherlint/C07/config.json");
const PASS:&[u8]=include_bytes!("../../../tests/fixtures/cipherlint/C07/pass.json");
const VIOLATION:&[u8]=include_bytes!("../../../tests/fixtures/cipherlint/C07/violation.json");
const PARTIAL:&[u8]=include_bytes!("../../../tests/fixtures/cipherlint/C07/partial.json");
fn call(args:&[&str],input:&[u8])->Output{
 let mut p=Command::new(env!("CARGO_BIN_EXE_cipherlint")).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
 let _=p.stdin.take().unwrap().write_all(input);p.wait_with_output().unwrap()
}
fn outcome(o:&Output,exit:i32)->Value{assert_eq!(o.status.code(),Some(exit),"{:?}",o);let v:Value=serde_json::from_slice(&o.stdout).unwrap();assert_eq!(v["exit_code"],exit);assert_eq!(v["scan_performed"],false);v}
fn err(args:&[&str],bytes:&[u8],exit:i32,code:&str){let o=call(args,bytes);let v=outcome(&o,exit);assert_eq!(v["code"],code);assert_eq!(v["status"],"error");assert_eq!(String::from_utf8_lossy(&o.stderr),format!("CipherLint: {code}\n"));}
#[test]fn policy_pass_and_violation_distinct(){
 for (wire,exit,status) in [(PASS,0,"pass"),(VIOLATION,1,"violation")]{let o=call(&["policy","--report","-"],wire);let v=outcome(&o,exit);assert_eq!(v["status"],status);assert_eq!(v["report_authenticity"],"unverified");assert!(o.stderr.is_empty());}
}
#[test]fn threshold_and_incomplete_precedence(){
 let o=call(&["policy","--report","-","--fail-on","critical"],VIOLATION);assert_eq!(outcome(&o,0)["matched_findings"],0);
 let o=call(&["policy","--report","-"],PARTIAL);assert_eq!(outcome(&o,3)["status"],"incomplete");assert_eq!(String::from_utf8_lossy(&o.stderr),"CipherLint: incomplete_report\n");
 for status in ["failed","unverified"]{let mut v:Value=serde_json::from_slice(PARTIAL).unwrap();v["status"]=status.into();v["findings"]=serde_json::json!([]);let o=call(&["policy","--report","-"],&serde_json::to_vec(&v).unwrap());assert_eq!(outcome(&o,3)["status"],"incomplete");}
}
#[test]fn malformed_and_unsupported_input(){
 err(&["policy","--report","-"],b"{",2,"invalid_json");
 err(&["policy","--report","-"],b"{}",2,"invalid_contract");
 err(&["scan","--config","-","--root","."],b"{\"schema_version\":\"2\"}",2,"unsupported_version");
 err(&["scan","--config","-","--root","."],b"{\"schema_version\":\"1\",\"schema_version\":\"1\"}",2,"invalid_json");
 err(&["policy","--report","-"],&vec![b' ';1_048_577],2,"size_limit");
}
#[test]fn invalid_args_fail_before_read(){
 for a in [vec!["scan","--config","-"],vec!["scan","--config","-","--root",".","--root","."],vec!["policy","--report","-","--fail-on","fatal"],vec!["policy","--report","-","--report","-"],vec!["policy","--report","file.json"],vec!["policy","--report","-","--root","."],vec!["policy","--report","-","--cancel","--cancel"],vec!["policy","--report","-","--fail-on","high","--fail-on","low"]]{err(&a,b"",2,"invalid_arguments");}
}
#[test]fn scan_valid_config_never_claims_success(){
 err(&["scan","--config","-","--root","."],CONFIG,2,"invalid_contract");
 let dir=std::env::temp_dir().join(format!("cipherlint-c07-missing-{}",std::process::id()));assert!(!dir.exists());
 err(&["scan","--config","-","--root",dir.to_str().unwrap()],CONFIG,3,"missing_prerequisite");assert!(!dir.exists());
}
#[test]fn restart_deterministic_no_source_execution(){
 let dir:PathBuf=std::env::temp_dir().join(format!("cipherlint-c07-no-execute-{}",std::process::id()));fs::create_dir(&dir).unwrap();fs::create_dir(dir.join("src")).unwrap();
 let marker=dir.join("executed");let script=format!("from pathlib import Path\nPath({}).write_text('unsafe')\n",serde_json::to_string(marker.to_str().unwrap()).unwrap());fs::write(dir.join("src/demo.py"),script).unwrap();
 let args=["scan","--config","-","--root",dir.to_str().unwrap()];let mut cfg:Value=serde_json::from_slice(CONFIG).unwrap();let digest=call(&["findings-digest"],b"");assert!(digest.status.success());cfg["rule_pack_digest"]=String::from_utf8(digest.stdout).unwrap().trim().into();let wire=serde_json::to_vec(&cfg).unwrap();let a=call(&args,&wire);let b=call(&args,&wire);assert_eq!(a.stdout,b.stdout);assert_eq!(a.stderr,b.stderr);assert!(matches!(a.status.code(),Some(0|3)));assert!(serde_json::from_slice::<Value>(&a.stdout).unwrap().get("scan_id").is_some());assert!(!dir.join("executed").exists());fs::remove_dir_all(dir).unwrap();
 let a=call(&["policy","--report","-"],VIOLATION);let b=call(&["policy","--report","-"],VIOLATION);assert_eq!(a.stdout,b.stdout);assert_eq!(a.stderr,b.stderr);
}
#[test]fn cancel_and_stalled_input_are_bounded(){
 err(&["scan","--config","-","--root",".","--cancel"],CONFIG,4,"cancelled");
 let start=Instant::now();let mut p=Command::new(env!("CARGO_BIN_EXE_cipherlint")).args(["policy","--report","-"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
 p.stdin.as_mut().unwrap().write_all(b"{").unwrap();
 loop{if p.try_wait().unwrap().is_some(){break}if start.elapsed()>Duration::from_secs(5){p.kill().unwrap();panic!("deadline exceeded")};thread::sleep(Duration::from_millis(10));}
 let o=p.wait_with_output().unwrap();assert_eq!(outcome(&o,4)["code"],"deadline_exceeded");
}

#[test]fn invalid_utf8_args_and_symlink_root_fail_closed(){
 use std::{ffi::OsString,os::unix::{ffi::OsStringExt,fs::symlink}};
 let o=Command::new(env!("CARGO_BIN_EXE_cipherlint")).arg("scan").arg(OsString::from_vec(vec![255])).output().unwrap();assert_eq!(outcome(&o,2)["code"],"invalid_arguments");
 let dir=std::env::temp_dir().join(format!("cipherlint-c07-link-{}",std::process::id()));symlink(std::env::current_dir().unwrap(),&dir).unwrap();
 err(&["scan","--config","-","--root",dir.to_str().unwrap()],CONFIG,3,"missing_prerequisite");fs::remove_file(dir).unwrap();
}
