// SPDX-License-Identifier: Apache-2.0
use crate::compiler::{Compiled,Error};
use cipherlint_core::{files::SourceFile,flow::{FlowResult,FlowFact,OriginKind,Summary,literal_bytes},ir::Role};
use serde::Serialize;
use std::{sync::atomic::{AtomicBool,Ordering},time::Instant};
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Observation{pub sink:&'static str,pub role:&'static str,pub origin:&'static str,pub fact:FlowFact,pub reuse_of:Vec<usize>}
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Finding{pub observation:usize,pub rule_id:String,pub severity:&'static str,pub confidence:&'static str,pub explanation:&'static str,pub remediation:&'static str}
pub fn message(id:&str)->Option<(&'static str,&'static str)>{
 match id{
 "hardcoded-key"=>Some(("A static string or byte literal supplies a candidate cryptographic key.","Load key material from an approved secret store or generate and manage it with a cryptographic RNG.")),
 "fixed-aead-nonce"=>Some(("A static string or byte literal supplies an AEAD nonce; repeated encryption can violate nonce uniqueness.","Generate or allocate a unique nonce for each encryption under the same key, following the AEAD API requirements.")),
 "reused-aead-nonce"=>Some(("Two recognized encryption calls in the same straight-line scope use the same observed key and nonce origins.","Allocate a fresh unique nonce for every encryption under a key; review prior ciphertext exposure and key rotation.")),
 _=>None
 }
}
fn check(d:Instant,c:&AtomicBool)->Result<(),Error>{if c.load(Ordering::Acquire){Err(Error::Cancelled)}else if Instant::now()>=d{Err(Error::Deadline)}else{Ok(())}}
pub fn evaluate(source:&SourceFile,r:&FlowResult,p:&Compiled,max:usize,d:Instant,c:&AtomicBool)->Result<(Vec<Observation>,Vec<Finding>),Error>{
 check(d,c)?;let mut obs=Vec::new();
 for f in &r.facts{check(d,c)?;if f.fact.role!=Role::Key||f.fact.api=="key-generator-return"{continue}
  let origin=if literal_bytes(source,&f.origin){"literal"}else if f.origin.kind==OriginKind::EntropyCandidate&&f.origin.entropy_api.is_some(){"entropy"}else{"unknown"};
  obs.push(Observation{sink:f.fact.api,role:"key",origin,fact:f.clone(),reuse_of:vec![]});
  if obs.len()>256{return Err(Error::Limit)}
 }
 let offset=obs.len();
 for a in &r.aead{check(d,c)?;let f=&a.nonce;
  let origin=if literal_bytes(source,&f.origin){"literal"}else if f.origin.kind==OriginKind::EntropyCandidate&&f.origin.entropy_api.is_some(){"entropy"}else{"unknown"};
  obs.push(Observation{sink:f.fact.api,role:"nonce",origin,fact:f.clone(),reuse_of:a.reuse_of.map(|i|vec![offset+i]).unwrap_or_default()});
  if obs.len()>256{return Err(Error::Limit)}
 }
 let mut facts=Vec::new();let mut owners=Vec::new();
 for (i,o) in obs.iter().enumerate(){check(d,c)?;
  if o.origin=="literal"{facts.push(o.fact.clone());owners.push(i);}
  if !o.reuse_of.is_empty(){let mut f=o.fact.clone();f.origin.kind=OriginKind::Api;f.origin.summary=Summary::Cipher;f.origin.entropy_api=None;facts.push(f);owners.push(i);}
 }
 let mut findings=Vec::new();
 for m in p.evaluate(&facts,max,d,c)?{let (explanation,remediation)=message(&m.rule_id).ok_or(Error::Invalid)?;
  findings.push(Finding{observation:owners[m.fact_index],rule_id:m.rule_id,severity:"high",confidence:"medium",explanation,remediation});}
 check(d,c)?;Ok((obs,findings))
}
