// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::budget::{self,Error};
use crate::scan_cli::error;
use std::{io::{self,Write},process::Command,sync::atomic::AtomicBool,time::{Duration,Instant}};
pub fn run(args:&[String],wire:Vec<u8>,duration:Duration,cancel:&AtomicBool)->i32{
 let deadline=Instant::now()+duration;
 let exe=match std::env::current_exe(){Ok(p)=>p,Err(_)=>return error("provider_unavailable",3)};
 let mut cmd=Command::new(exe);cmd.arg("__analysis-worker").args(args).env_clear().env("PATH","/usr/bin:/bin").env("LANG","C.UTF-8");
 // Source content is never used as a command, path to a program or environment.
 let out=match budget::supervise(cmd,wire,deadline,cancel){
  Ok(v)=>v,Err(e)=>return match e{Error::Deadline=>error("deadline_exceeded",4),Error::Cancelled=>error("cancelled",4),Error::Provider=>error("provider_unavailable",3),Error::OutputLimit=>error("size_limit",2),Error::WorkerFailed=>error("analysis_worker_failed",3)}
 };
 let scan=args.first().is_some_and(|s|s=="scan");
 if !(matches!(out.code,0|2|3|4)||scan&&out.code==1)||out.stdout.is_empty(){return error("analysis_worker_failed",3)}
 // All analysis routes emit exactly one typed JSON object; reject truncated,
 // contradictory or unexpected worker output before releasing any bytes.
 let v:serde_json::Value=match serde_json::from_slice(&out.stdout){Ok(v)=>v,Err(_)=>return error("analysis_worker_failed",3)};
 if !v.is_object(){return error("analysis_worker_failed",3)}
 let sarif=v["version"]=="2.1.0"&&v.get("runs").is_some();
 if sarif{
  if v["runs"][0]["invocations"][0]["exitCode"].as_i64()!=Some(out.code as i64){return error("analysis_worker_failed",3)}
 }else if scan&&v.get("scan_id").is_some(){
  let budget=crate::contracts::Budget::new(deadline.saturating_duration_since(Instant::now()),std::sync::Arc::new(AtomicBool::new(false)));
  if let Err(e)=crate::contracts::validate("result",&out.stdout,&budget){return crate::scan_cli::contract_error(e)}
  let threshold=args.windows(2).find(|a|a[0]=="--fail-on").map(|a|a[1].as_str()).unwrap_or("high");
  let expected=if v["status"]!="complete"{3}else if threshold!="critical"&&v["findings"].as_array().is_some_and(|a|!a.is_empty()){1}else{0};
  if out.code!=expected{return error("analysis_worker_failed",3)}
 }else if scan&&v["kind"]!="cli-error"{return error("analysis_worker_failed",3)}else if v["schema_version"]!="1"||v["exit_code"].as_i64()!=Some(out.code as i64)||v["scan_performed"]!=false{return error("analysis_worker_failed",3)}
 if out.code==0&&v["status"]=="incomplete"{return error("analysis_worker_failed",3)}
 if Instant::now()>=deadline{return error("deadline_exceeded",4)}
 if io::stderr().lock().write_all(&out.stderr).is_err(){return error("io_error",3)}
 let mut stdout=io::stdout().lock();
 if stdout.write_all(&out.stdout).and_then(|_|stdout.flush()).is_err(){return 3}
 out.code
}
