// SPDX-License-Identifier: Apache-2.0
//! Local baseline overlay. A categorical finding ID is never sufficient for suppression.
use crate::{findings::{Finding,MAX_FINDINGS},portable};
use serde::{Serialize,Deserialize};
use std::{collections::{BTreeMap,BTreeSet},sync::atomic::{AtomicBool,Ordering},time::Instant};
pub const MAX_FUTURE_SECONDS:u64=366*86400;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Invalid,Limit,Provider,Deadline,Cancelled}
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry{pub finding_id:String,pub pack_digest:String,pub content_mac:String,pub rationale:String,pub expires_at:u64}
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Decision{pub finding_id:String,pub content_mac:String,pub status:&'static str}
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Outcome{pub evaluated_at:u64,pub entries:Vec<Entry>,pub decisions:Vec<Decision>,pub unused_entry_ids:Vec<String>,pub active_count:usize,pub suppressed_count:usize}
fn check(d:Instant,c:&AtomicBool)->Result<(),Error>{if c.load(Ordering::Acquire){Err(Error::Cancelled)}else if Instant::now()>=d{Err(Error::Deadline)}else{Ok(())}}
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn id(s:&str)->bool{s.strip_prefix("cl1-").is_some_and(hex)}
fn decode(s:&str)->Result<[u8;32],Error>{
 if !hex(s){return Err(Error::Invalid)}
 let mut b=[0u8;32];for(i,x)in b.iter_mut().enumerate(){*x=u8::from_str_radix(&s[2*i..2*i+2],16).map_err(|_|Error::Invalid)?}Ok(b)
}
/// Standard HMAC-SHA256 using the existing absolute, pinned OS digest provider.
/// The secret key and raw source bytes are never written to report or command arguments.
fn hmac(key:&[u8;32],bytes:&[u8],d:Instant,c:&AtomicBool)->Result<String,Error>{
 check(d,c)?;
 let mut inner=vec![0x36;64];let mut outer=vec![0x5c;64];
 for(i,b)in key.iter().enumerate(){inner[i]^=*b;outer[i]^=*b}
 inner.extend_from_slice(bytes);
 let h=portable::digest(&inner).map_err(|_|Error::Provider)?;check(d,c)?;
 outer.extend_from_slice(&decode(&h).map_err(|_|Error::Provider)?);
 let mac=portable::digest(&outer).map_err(|_|Error::Provider)?;check(d,c)?;
 if !hex(&mac){return Err(Error::Provider)}Ok(mac)
}
pub struct Key([u8;32]);
impl Key{
 pub fn parse(s:&str)->Result<Self,Error>{let b=decode(s)?;if b.iter().all(|x|*x==0){return Err(Error::Invalid)}Ok(Self(b))}
}
pub fn fingerprint(key:&Key,path:&str,bytes:&[u8],d:Instant,c:&AtomicBool)->Result<String,Error>{
 if path.is_empty()||path.len()>512||bytes.len()>2_097_152||path.split('/').any(|p|p.is_empty()||p=="."||p==".."||!p.bytes().all(|b|b.is_ascii_alphanumeric()||b"_.-".contains(&b))){return Err(Error::Invalid)}
 let mut wire=b"cipherlint-baseline-file-v1\0".to_vec();wire.extend_from_slice(path.as_bytes());wire.push(0);wire.extend_from_slice(bytes);
 hmac(&key.0,&wire,d,c)
}
pub fn validate_entries(entries:&[Entry],now:u64)->Result<(),Error>{
 if entries.len()>MAX_FINDINGS{return Err(Error::Limit)}
 if now==0||now>253_402_300_799{return Err(Error::Invalid)}
 let mut ids=BTreeSet::new();
 for e in entries{
  if !id(&e.finding_id)||!ids.insert(&e.finding_id)||!hex(&e.pack_digest)||!hex(&e.content_mac)||e.rationale.trim()!=e.rationale||e.rationale.is_empty()||e.rationale.len()>512||!e.rationale.bytes().all(|b|(32..=126).contains(&b))||e.expires_at==0||e.expires_at>now.saturating_add(MAX_FUTURE_SECONDS){return Err(Error::Invalid)}
 }
 Ok(())
}
pub fn evaluate(findings:&[Finding],macs:&BTreeMap<String,String>,mut entries:Vec<Entry>,now:u64,complete:bool,d:Instant,c:&AtomicBool)->Result<Outcome,Error>{
 check(d,c)?;validate_entries(&entries,now)?;
 if findings.len()>MAX_FINDINGS{return Err(Error::Limit)}
 entries.sort_by(|a,b|a.finding_id.cmp(&b.finding_id));
 let by_id:BTreeMap<_,_>=entries.iter().map(|e|(e.finding_id.as_str(),e)).collect();let mut seen=BTreeSet::new();let mut decisions=Vec::new();let mut suppressed=0;
 for f in findings{check(d,c)?;
  if !id(&f.id)||!seen.insert(f.id.as_str()){return Err(Error::Invalid)}
  let mac=macs.get(&f.candidate.path).filter(|s|hex(s)).ok_or(Error::Invalid)?;
  let status=match by_id.get(f.id.as_str()){
   None=>"active",
   Some(e) if e.expires_at<=now=>"expired",
   Some(e) if e.pack_digest!=f.candidate.pack_digest=>"changed_rule",
   Some(e) if e.content_mac!=*mac=>"changed_code",
   Some(_) if !complete=>"incomplete",
   Some(_)=>"suppressed_baseline"
  };
  if status=="suppressed_baseline"{suppressed+=1}
  decisions.push(Decision{finding_id:f.id.clone(),content_mac:mac.clone(),status});
 }
 let unused_entry_ids=entries.iter().filter(|e|!seen.contains(e.finding_id.as_str())).map(|e|e.finding_id.clone()).collect();
 check(d,c)?;Ok(Outcome{evaluated_at:now,entries,decisions,unused_entry_ids,active_count:findings.len()-suppressed,suppressed_count:suppressed})
}
#[cfg(test)]
mod tests{
 use super::*;use std::time::Duration;
 #[test]fn baseline_hmac_known_vector(){
  // RFC 4231 case 1; a 20-byte key padded to SHA-256's 32-byte API key.
  let mut key=[0;32];key[..20].fill(0x0b);
  assert_eq!(hmac(&key,b"Hi There",Instant::now()+Duration::from_secs(5),&AtomicBool::new(false)).unwrap(),"b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
 }
}
