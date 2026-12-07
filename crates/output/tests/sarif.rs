// SPDX-License-Identifier: Apache-2.0
use cipherlint_core::findings::{self,Candidate,Finding};
use cipherlint_output::sarif::{self,Error};
use cipherlint_parsers::php::Span;
use serde_json::{json,Value};
use std::{sync::atomic::AtomicBool,time::{Instant,Duration}};
fn candidate(path:&str,disposition:&'static str)->Candidate{
 let span=Span{start_byte:5,end_byte:10,start_line:2,end_line:2,start_column:1,end_column:6};
 Candidate{path:path.into(),language:"python",rule_id:"tls-verification-disabled".into(),rule_version:"1",pack_digest:"a".repeat(64),api:"requests.get",category:"verify",span,matched_facts:vec![span],explanation:"Explicit candidate TLS verification disablement.",remediation:"Enable verification.",limitation:"Bounded direct candidate.",disposition}
}
fn fixture()->(Value,Vec<Finding>){
 let c=AtomicBool::new(false);let d=Instant::now()+Duration::from_secs(3);
 let findings=findings::assign(vec![candidate("src/a.py","active"),candidate("src/tests/a.py","suppressed_test")],d,&c).unwrap();
 let v=json!({"schema_version":"1","kind":"stable-findings","identity_version":"1","status":"evaluated","exit_code":0,"scan_performed":false,"digest":"b".repeat(64),"packs":{"randomness":"c".repeat(64),"key_nonce":"d".repeat(64),"hash_kdf":"e".repeat(64),"tls":"a".repeat(64)},"coverage":{"file_count":2,"parsed":2,"unresolved":0,"finding_count":2,"suppressed_count":1,"ignored_entries":0,"unsupported_entries":0},"files":[{"path":"src/a.py","language":"python","bytes":20,"parsed":true,"unresolved":0},{"path":"src/tests/a.py","language":"python","bytes":20,"parsed":true,"unresolved":0}]});
 (v,findings)
}
#[test]fn sarif_stable_fingerprints_relative_locations_and_suppression(){
 let(v,f)=fixture();let d=Instant::now()+Duration::from_secs(3);let c=AtomicBool::new(false);
 let s=sarif::render(&v,&f,"0.1.0",d,&c).unwrap();assert_eq!(s,sarif::render(&v,&f,"0.1.0",d,&c).unwrap());
 let r=&s["runs"][0];assert_eq!(s["version"],"2.1.0");assert_eq!(r["tool"]["driver"]["rules"].as_array().unwrap().len(),1);
 for(i,x)in f.iter().enumerate(){let result=&r["results"][i];assert_eq!(result["partialFingerprints"]["cipherlintFindingId/v1"],x.id);assert_eq!(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],x.candidate.path);assert_eq!(result["relatedLocations"][0]["physicalLocation"]["region"]["byteLength"],5);assert_eq!(result["level"],"error");assert!(result["locations"][0]["physicalLocation"]["region"].get("startColumn").is_none());}
 assert_eq!(r["results"][1]["suppressions"][0]["status"],"underReview");assert_eq!(r["invocations"][0]["executionSuccessful"],true);
}
#[test]fn sarif_rejects_unsafe_paths_missing_evidence_and_limits(){
 let(v,f)=fixture();let d=Instant::now()+Duration::from_secs(3);let c=AtomicBool::new(false);
 let mut b=v.clone();b["files"][0]["path"]=json!("../escape.py");assert_eq!(sarif::render(&b,&f,"0.1.0",d,&c),Err(Error::Invalid));
 let mut b=v.clone();b["files"][0]["bytes"]=json!(1);assert_eq!(sarif::render(&b,&f,"0.1.0",d,&c),Err(Error::Invalid));
 let mut b=v.clone();b["packs"]["tls"]=json!("wrong");assert_eq!(sarif::render(&b,&f,"0.1.0",d,&c),Err(Error::Invalid));
 assert_eq!(sarif::render(&v,&[], "0.1.0",d,&c),Err(Error::Invalid));
 assert_eq!(sarif::render(&v,&vec![f[0].clone();257],"0.1.0",d,&c),Err(Error::Limit));
 assert_eq!(sarif::render(&v,&f,"0.1.0",d,&AtomicBool::new(true)),Err(Error::Cancelled));
 assert_eq!(sarif::render(&v,&f,"0.1.0",Instant::now(),&c),Err(Error::Deadline));
}
#[test]fn sarif_incomplete_not_clean(){
 let(mut v,f)=fixture();v["status"]=json!("incomplete");v["exit_code"]=json!(3);v["coverage"]["unresolved"]=json!(1);v["files"][0]["unresolved"]=json!(1);
 let s=sarif::render(&v,&f,"0.1.0",Instant::now()+Duration::from_secs(3),&AtomicBool::new(false)).unwrap();assert_eq!(s["runs"][0]["invocations"][0]["executionSuccessful"],false);assert_eq!(s["runs"][0]["properties"]["coverageStatus"],"incomplete");
}
