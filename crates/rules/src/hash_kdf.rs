// SPDX-License-Identifier: Apache-2.0
//! Context-sensitive C16 candidate policy. The low-work threshold is a conservative
//! detection floor, not a recommended production KDF parameter or completeness claim.
use cipherlint_core::hash_kdf::{Analysis,Context,Primitive};
use crate::compiler::Error;
use serde::Serialize;
use std::{sync::atomic::{AtomicBool,Ordering},time::Instant};
pub const PACK:&[u8]=include_bytes!("../../../rules/hash-kdf.yaml");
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
