// SPDX-License-Identifier: Apache-2.0
//! Versioned identity over categorical facts; never hash secret/source values.
use crate::portable;
use cipherlint_parsers::php::Span;
use serde::Serialize;
use std::{collections::BTreeMap,sync::atomic::{AtomicBool,Ordering},time::Instant};
pub const MAX_FINDINGS:usize=256;
pub const VERSION:&str="1";
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Invalid,Limit,Collision,Provider,Cancelled,Deadline}
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Candidate{
 pub path:String,pub language:&'static str,pub rule_id:String,pub rule_version:&'static str,pub pack_digest:String,
 pub api:&'static str,pub category:&'static str,pub span:Span,pub matched_facts:Vec<Span>,
 pub explanation:&'static str,pub remediation:&'static str,pub limitation:&'static str,pub disposition:&'static str,
}
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Finding{pub id:String,pub identity_version:&'static str,pub occurrence:usize,#[serde(flatten)]pub candidate:Candidate}
fn check(d:Instant,c:&AtomicBool)->Result<(),Error>{if c.load(Ordering::Acquire){Err(Error::Cancelled)}else if Instant::now()>=d{Err(Error::Deadline)}else{Ok(())}}
fn valid_token(s:&str)->bool{!s.is_empty()&&s.len()<=128&&s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'))}
fn valid_span(s:&Span)->bool{s.start_byte<s.end_byte&&s.end_byte<=2_097_152&&s.start_line>0&&s.start_column>0&&s.end_line>0&&s.end_column>0&&(s.start_line<s.end_line||s.start_line==s.end_line&&s.start_column<=s.end_column)}
fn valid(x:&Candidate)->bool{
 !x.path.is_empty()&&x.path.len()<=512&&x.path.split('/').count()<=32&&x.path.split('/').all(|p|p!="."&&p!=".."&&!p.is_empty()&&p.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'|b'.')))
 &&matches!(x.language,"php"|"python")&&x.path.ends_with(if x.language=="php"{".php"}else{".py"})
 &&valid_token(&x.rule_id)&&valid_token(x.api)&&valid_token(x.category)&&x.rule_version==VERSION
 &&x.pack_digest.len()==64&&x.pack_digest.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))
 &&valid_span(&x.span)&&!x.matched_facts.is_empty()&&x.matched_facts.len()<=4&&x.matched_facts[0]==x.span&&x.matched_facts.iter().all(valid_span)
 &&[x.explanation,x.remediation,x.limitation].iter().all(|s|!s.is_empty()&&s.len()<=1024)&&matches!(x.disposition,"active"|"suppressed_test")
}
fn group(x:&Candidate)->(&str,&str,&str,&str,&str,&str){(&x.path,x.language,&x.rule_id,x.rule_version,x.api,x.category)}
pub fn canonical(x:&Candidate,occurrence:usize)->Result<Vec<u8>,Error>{
 if !valid(x)||occurrence>=MAX_FINDINGS{return Err(Error::Invalid)}
 serde_json::to_vec(&( "cipherlint-finding",VERSION,&x.path,x.language,&x.rule_id,x.rule_version,x.api,x.category,occurrence)).map_err(|_|Error::Invalid)
}
pub fn assign(candidates:Vec<Candidate>,d:Instant,c:&AtomicBool)->Result<Vec<Finding>,Error>{
 assign_with(candidates,d,c,|bytes|portable::digest(bytes).map_err(|_|Error::Provider))
}
fn assign_with(mut candidates:Vec<Candidate>,d:Instant,c:&AtomicBool,hash:impl Fn(&[u8])->Result<String,Error>)->Result<Vec<Finding>,Error>{
 check(d,c)?;if candidates.len()>MAX_FINDINGS{return Err(Error::Limit)}
 if candidates.iter().any(|x|!valid(x)){return Err(Error::Invalid)}
 candidates.sort_by(|a,b|group(a).cmp(&group(b)).then_with(||(a.span.start_byte,a.span.end_byte).cmp(&(b.span.start_byte,b.span.end_byte))));
 let mut out:Vec<Finding>=Vec::new();let mut ids=BTreeMap::new();
 for candidate in candidates{check(d,c)?;
  let occurrence=if let Some(prev)=out.last(){if group(&prev.candidate)==group(&candidate){
   if prev.candidate.span==candidate.span{if prev.candidate==candidate{continue}else{return Err(Error::Invalid)}}
   prev.occurrence+1
  }else{0}}else{0};
  let bytes=canonical(&candidate,occurrence)?;let digest=hash(&bytes)?;check(d,c)?;
  if digest.len()!=64||!digest.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')){return Err(Error::Provider)}
  let id=format!("cl1-{digest}");
  if ids.insert(id.clone(),bytes).is_some(){return Err(Error::Collision)}
  out.push(Finding{id,identity_version:VERSION,occurrence,candidate});
 }
 check(d,c)?;Ok(out)
}
#[cfg(test)]
mod tests{
 use super::*;use std::time::Duration;
 #[test]fn finding_hash_collision_fails_closed(){
  let span=Span{start_byte:1,end_byte:2,start_line:1,end_line:1,start_column:2,end_column:3};
  let a=Candidate{path:"a.py".into(),language:"python",rule_id:"test-rule".into(),rule_version:VERSION,pack_digest:"a".repeat(64),api:"api",category:"kind",span,matched_facts:vec![span],explanation:"reason",remediation:"fix",limitation:"bounded",disposition:"active"};
  let mut b=a.clone();b.path="b.py".into();
  let c=AtomicBool::new(false);let d=Instant::now()+Duration::from_secs(5);
  assert_eq!(assign_with(vec![a.clone(),b],d,&c,|_|Ok("a".repeat(64))),Err(Error::Collision));
  assert_eq!(assign_with(vec![a],d,&c,|_|Err(Error::Provider)),Err(Error::Provider));
 }
}
