// SPDX-License-Identifier: Apache-2.0
//! C07: scan admission/configuration and imported-report policy evaluation, never source execution.
use crate::contracts::{self,Budget,ScanResult,Severity,Status};
use serde_json::{json,Value};
use std::{io::{self,Write},path::PathBuf,sync::{Arc,atomic::AtomicBool},time::Duration};
const CLEAN:i32=0;
const POLICY:i32=1;
const INVALID:i32=2;
const FAILURE:i32=3;
const CANCELLED:i32=4;
#[derive(Clone,Copy)]
enum Threshold{Info,Low,Medium,High,Critical}
impl Threshold{
 fn parse(s:&str)->Option<Self>{Some(match s{"info"=>Self::Info,"low"=>Self::Low,"medium"=>Self::Medium,"high"=>Self::High,"critical"=>Self::Critical,_=>return None})}
 fn name(self)->&'static str{match self{Self::Info=>"info",Self::Low=>"low",Self::Medium=>"medium",Self::High=>"high",Self::Critical=>"critical"}}
 fn rank(self)->u8{match self{Self::Info=>0,Self::Low=>1,Self::Medium=>2,Self::High=>3,Self::Critical=>4}}
}
fn rank(s:&Severity)->u8{match s{Severity::Info=>0,Severity::Low=>1,Severity::Medium=>2,Severity::High=>3,Severity::Critical=>4}}
#[derive(Clone,Copy,PartialEq,Eq)]
enum Mode{Scan,Policy}
struct Options{mode:Mode,root:Option<PathBuf>,threshold:Threshold,cancel:bool}
fn parse(args:&[String])->Result<Options,()>{
 let mode=match args.first().map(String::as_str){Some("scan")=>Mode::Scan,Some("policy")=>Mode::Policy,_=>return Err(())};
 let mut o=Options{mode,root:None,threshold:Threshold::High,cancel:false};
 let(mut wire,mut threshold)=(false,false);let mut i=1;
 while i<args.len(){
  match args[i].as_str(){
   "--config"|"--report"=>{
    let correct=if mode==Mode::Scan{"--config"}else{"--report"};
    if wire||args[i]!=correct||args.get(i+1).map(String::as_str)!=Some("-"){return Err(())}wire=true;i+=2;
   },
   "--root" if mode==Mode::Scan=>{if o.root.is_some(){return Err(())}let v=args.get(i+1).ok_or(())?;if v.is_empty()||v.starts_with('-'){return Err(())}o.root=Some(PathBuf::from(v));i+=2;},
   "--fail-on"=>{if threshold{return Err(())}o.threshold=Threshold::parse(args.get(i+1).ok_or(())?).ok_or(())?;threshold=true;i+=2;},
   "--cancel"=>{if o.cancel{return Err(())}o.cancel=true;i+=1;},
   _=>return Err(())
  }
 }
 if !wire||(mode==Mode::Scan&&o.root.is_none()){return Err(())}
 Ok(o)
}
pub(crate) fn emit(value:Value,code:i32)->i32{
 let mut out=io::stdout().lock();
 if writeln!(out,"{value}").and_then(|_|out.flush()).is_err(){let _=writeln!(io::stderr().lock(),"CipherLint: output_io_error");return FAILURE}
 code
}
pub(crate) fn error(code:&str,exit:i32)->i32{
 let _=writeln!(io::stderr().lock(),"CipherLint: {code}");
 emit(json!({"schema_version":"1","kind":"cli-error","status":"error","code":code,"exit_code":exit,"scan_performed":false}),exit)
}
pub fn invalid_arguments()->i32{error("invalid_arguments",INVALID)}
pub(crate) fn contract_error(e:contracts::Error)->i32{
 let exit=match e{contracts::Error::Deadline|contracts::Error::Cancelled=>CANCELLED,contracts::Error::Io=>FAILURE,_=>INVALID};
 error(e.code(),exit)
}
pub fn run(args:&[String])->i32{
 if args.len()==2&&args[1]=="--help"{
  println!("{}",if args[0]=="scan"{"Usage: cipherlint scan --config - --root DIR [--fail-on info|low|medium|high|critical] [--cancel]\nC04 input JSON via stdin. Scanner unavailable in C07."}else{"Usage: cipherlint policy --report - [--fail-on info|low|medium|high|critical] [--cancel]\nEvaluate imported report metadata, not source or report authenticity."});return CLEAN
 }
 let o=match parse(args){Ok(o)=>o,Err(())=>return invalid_arguments()};
 let budget=Budget::new(Duration::from_secs(2),Arc::new(AtomicBool::new(o.cancel)));
 let bytes=match contracts::read_bounded(&budget){Ok(b)=>b,Err(e)=>return contract_error(e)};
 let kind=if o.mode==Mode::Scan{"input"}else{"result"};
 let value=match contracts::validate_value(kind,&bytes,&budget){Ok(v)=>v,Err(e)=>return contract_error(e)};
 if o.mode==Mode::Scan{
  // C08 owns traversal and confinement. Do not open any configured target in C07.
  let root=o.root.as_ref().expect("parsed root");
  match std::fs::symlink_metadata(root){Ok(m) if m.is_dir()&&!m.file_type().is_symlink()=>{},_=>return error("missing_prerequisite",FAILURE)}
  if crate::verify_providers().is_err(){return error("provider_unavailable",FAILURE)}
  return error("scanner_unavailable",FAILURE)
 }
 let result:ScanResult=match serde_json::from_value(value){Ok(r)=>r,Err(_)=>return error("invalid_contract",INVALID)};
 let count=result.findings.len();
 let matched=result.findings.iter().filter(|f|rank(&f.severity)>=o.threshold.rank()).count();
 let report_status=match result.status{Status::Complete=>"complete",Status::Partial=>"partial",Status::Failed=>"failed",Status::Unverified=>"unverified"};
 let (outcome,exit)=if !matches!(result.status,Status::Complete){("incomplete",FAILURE)}else if matched>0{("violation",POLICY)}else{("pass",CLEAN)};
 if exit==FAILURE{let _=writeln!(io::stderr().lock(),"CipherLint: incomplete_report");}
 emit(json!({"schema_version":"1","kind":"policy-evaluation","status":outcome,"exit_code":exit,"threshold":o.threshold.name(),"report_status":report_status,"finding_count":count,"matched_findings":matched,"report_authenticity":"unverified","scan_performed":false}),exit)
}
