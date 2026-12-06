// SPDX-License-Identifier: Apache-2.0
//! C13 finite declarative rule graph. No code, regex, scripts, plugins or source execution.
use cipherlint_core::{flow::{FlowFact,OriginKind,Summary,EntropyQuality,entropy_quality},ir::Role,portable};
use serde::{Serialize,Deserialize};
use std::{collections::{BTreeMap,BTreeSet},sync::atomic::{AtomicBool,Ordering},time::Instant};
pub const MAX_PACK_BYTES:usize=65_536;
pub const MAX_RULES:usize=64;
pub const MAX_REQUIRES:usize=8;
pub const MAX_EVALUATED_FACTS:usize=4096;
pub const BUILTIN:&[u8]=include_bytes!("../../../rules/foundation.json");
pub const KEY_NONCE:&[u8]=include_bytes!("../../../rules/key-nonce.yaml");
pub const RANDOMNESS:&[u8]=include_bytes!("../../../rules/randomness.yaml");
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Invalid,Version,Limit,Cancelled,Deadline,Provider}
impl Error{pub fn code(self)->&'static str{match self{Self::Invalid=>"invalid_contract",Self::Version=>"unsupported_version",Self::Limit=>"size_limit",Self::Cancelled=>"cancelled",Self::Deadline=>"deadline_exceeded",Self::Provider=>"provider_unavailable"}}}
fn check(deadline:Instant,cancel:&AtomicBool)->Result<(),Error>{if cancel.load(Ordering::Acquire){Err(Error::Cancelled)}else if Instant::now()>=deadline{Err(Error::Deadline)}else{Ok(())}}
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule{pub id:String,pub role:Role,pub origin:OriginKind,pub summary:Summary,pub requires:Vec<String>,#[serde(default,skip_serializing_if="Option::is_none")] pub entropy_quality:Option<EntropyQuality>}
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pack{pub schema_version:String,pub rules:Vec<Rule>}
#[derive(Debug)]
pub struct Compiled{pack:Pack,digest:String,order:Vec<usize>,dependencies:Vec<Vec<usize>>}
fn valid_id(s:&str)->bool{!s.is_empty()&&s.len()<=128&&s.as_bytes()[0].is_ascii_lowercase()&&s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')}
fn compatible(r:&Rule)->bool{match r.origin{OriginKind::Unknown|OriginKind::Literal=>r.summary==Summary::None,OriginKind::EntropyCandidate=>r.summary==Summary::Entropy,OriginKind::CallCandidate=>matches!(r.summary,Summary::Hash|Summary::Cipher),OriginKind::Api=>r.summary!=Summary::Entropy}}
pub fn compile(bytes:&[u8],deadline:Instant,cancel:&AtomicBool)->Result<Compiled,Error>{
 check(deadline,cancel)?;
 if bytes.len()>MAX_PACK_BYTES{return Err(Error::Limit)}
 // Typed deserialization rejects duplicate/unknown fields and arbitrary expressions.
 let raw:serde_json::Value=serde_json::from_slice(bytes).map_err(|_|Error::Invalid)?;
 if !raw.is_object()||!raw.get("rules").and_then(|r|r.as_array()).is_some_and(|rules|rules.iter().all(|r|r.is_object()&&r.get("entropy_quality").is_none_or(|v|v.is_string()))){return Err(Error::Invalid)}
 // Decode the original bytes (not the Value) so duplicate keys cannot disappear.
 let mut pack:Pack=serde_json::from_slice(bytes).map_err(|_|Error::Invalid)?;
 if pack.schema_version!="1"{return Err(Error::Version)}
 if pack.rules.is_empty(){return Err(Error::Invalid)}
 if pack.rules.len()>MAX_RULES{return Err(Error::Limit)}
 for r in &mut pack.rules{check(deadline,cancel)?;
  if r.requires.len()>MAX_REQUIRES{return Err(Error::Limit)}
  if !valid_id(&r.id)||!compatible(r)||r.entropy_quality.is_some()&&(r.origin!=OriginKind::EntropyCandidate||r.summary!=Summary::Entropy)||!r.requires.iter().all(|x|valid_id(x)){return Err(Error::Invalid)}
  r.requires.sort();if r.requires.windows(2).any(|w|w[0]==w[1]){return Err(Error::Invalid)}
 }
 pack.rules.sort_by(|a,b|a.id.cmp(&b.id));
 let ids:BTreeMap<_,_>=pack.rules.iter().enumerate().map(|(i,r)|(r.id.as_str(),i)).collect();
 if ids.len()!=pack.rules.len(){return Err(Error::Invalid)}
 let dependencies:Vec<Vec<usize>>=pack.rules.iter().map(|r|r.requires.iter().map(|id|ids.get(id.as_str()).copied().ok_or(Error::Invalid)).collect()).collect::<Result<_,_>>()?;
 // Deterministic Kahn-style resolution; no recursion, maximum 64 passes.
 let mut order=Vec::new();let mut done=BTreeSet::new();
 while order.len()<pack.rules.len(){check(deadline,cancel)?;
  let Some(i)=(0..pack.rules.len()).find(|i|!done.contains(i)&&dependencies[*i].iter().all(|d|done.contains(d)))else{return Err(Error::Invalid)};
  done.insert(i);order.push(i);
 }
 let canonical=serde_json::to_vec(&pack).map_err(|_|Error::Invalid)?;
 if canonical.len()>MAX_PACK_BYTES{return Err(Error::Limit)}
 check(deadline,cancel)?;
 let digest=portable::digest(&canonical).map_err(|_|Error::Provider)?;
 check(deadline,cancel)?;
 Ok(Compiled{pack,digest,order,dependencies})
}
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Match{pub fact_index:usize,pub rule_id:String}
impl Compiled{
 pub fn pack(&self)->&Pack{&self.pack}
 pub fn digest(&self)->&str{&self.digest}
 pub fn evaluate(&self,facts:&[FlowFact],max_matches:usize,deadline:Instant,cancel:&AtomicBool)->Result<Vec<Match>,Error>{
  check(deadline,cancel)?;
  if facts.len()>MAX_EVALUATED_FACTS||max_matches>4096{return Err(Error::Limit)}
  let mut out=Vec::new();
  for (fact_index,f) in facts.iter().enumerate(){check(deadline,cancel)?;
   let mut matched=[false;MAX_RULES];
   for &i in &self.order{check(deadline,cancel)?;let r=&self.pack.rules[i];
    matched[i]=r.role==f.fact.role&&r.origin==f.origin.kind&&r.summary==f.origin.summary&&r.entropy_quality.is_none_or(|q|f.origin.entropy_api.and_then(entropy_quality)==Some(q))&&self.dependencies[i].iter().all(|&d|matched[d]);
   }
   for (i,r) in self.pack.rules.iter().enumerate(){if matched[i]{if out.len()>=max_matches{return Err(Error::Limit)}out.push(Match{fact_index,rule_id:r.id.clone()});}}
  }
  check(deadline,cancel)?;Ok(out)
 }
}
