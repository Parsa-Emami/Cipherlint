// SPDX-License-Identifier: Apache-2.0
//! Context-sensitive C16 candidate policy. The low-work threshold is a conservative
//! detection floor, not a recommended production KDF parameter or completeness claim.
use cipherlint_core::hash_kdf::{Analysis,Context,Primitive};
use crate::compiler::Error;
use serde::{Serialize,Deserialize};
use std::{sync::atomic::{AtomicBool,Ordering},time::Instant};
pub const PACK:&[u8]=include_bytes!("../../../rules/hash-kdf.yaml");
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyRule{id:String,context:String,primitive:String,#[serde(default,skip_serializing_if="Option::is_none")]max_iterations:Option<u32>}
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyPack{schema_version:String,rules:Vec<PolicyRule>}
pub fn digest(bytes:&[u8],d:Instant,c:&AtomicBool)->Result<String,Error>{
 check(d,c)?;if bytes.len()>65536{return Err(Error::Limit)}
 let mut p:PolicyPack=serde_json::from_slice(bytes).map_err(|_|Error::Invalid)?;
 if p.schema_version!="1"{return Err(Error::Version)}
 if p.rules.len()!=2{return Err(Error::Invalid)}
 p.rules.sort_by(|a,b|a.id.cmp(&b.id));
 let expected:PolicyPack=serde_json::from_slice(PACK).map_err(|_|Error::Invalid)?;
 if p!=expected{return Err(Error::Invalid)}
 let canonical=serde_json::to_vec(&p).map_err(|_|Error::Invalid)?;
 let result=cipherlint_core::portable::digest(&canonical).map_err(|_|Error::Provider)?;
 check(d,c)?;Ok(result)
}
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Finding{pub observation:usize,pub rule_id:&'static str,pub severity:&'static str,pub confidence:&'static str}
fn check(d:Instant,c:&AtomicBool)->Result<(),Error>{if c.load(Ordering::Acquire){Err(Error::Cancelled)}else if Instant::now()>=d{Err(Error::Deadline)}else{Ok(())}}
pub fn evaluate(a:&Analysis,max:usize,d:Instant,c:&AtomicBool)->Result<Vec<Finding>,Error>{
 check(d,c)?;
 // Fixed, bounded rule pack; validate exact policy entries before evaluation.
 let pack:serde_json::Value=serde_json::from_slice(PACK).map_err(|_|Error::Invalid)?;
 let expected=serde_json::json!({"schema_version":"1","rules":[{"id":"password-fast-hash","context":"password_storage","primitive":"fast_hash"},{"id":"password-low-work-pbkdf2","context":"password_storage","primitive":"pbkdf2","max_iterations":1000}]});
 if pack!=expected{return Err(Error::Invalid)}
 let mut out=Vec::new();
 for(i,o)in a.observations.iter().enumerate(){check(d,c)?;
  if o.context!=Context::PasswordStorage{continue}
  let id=match o.primitive{Primitive::FastHash=>"password-fast-hash",Primitive::Pbkdf2 if o.iterations.is_some_and(|n|n<=1000)=>"password-low-work-pbkdf2",_=>continue};
  if out.len()>=max{return Err(Error::Limit)}
  out.push(Finding{observation:i,rule_id:id,severity:"high",confidence:"medium"});
 }
 check(d,c)?;Ok(out)
}
