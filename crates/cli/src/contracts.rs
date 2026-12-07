// SPDX-License-Identifier: Apache-2.0
//! C04 metadata validation only. No path resolution, source execution, or scan admission.
use serde::{Deserialize, Deserializer, de::{self, Visitor, MapAccess, SeqAccess}};
use serde_json::{Value, Map, json};
use regex::Regex;
use std::collections::HashMap;
use std::{fmt, io::{self,Read}, sync::{Arc,atomic::{AtomicBool,Ordering},mpsc}, time::{Duration,Instant}};
pub const MAX_BYTES:usize=1_048_576;
const MAX_NODES:usize=20_000;
const MAX_DEPTH:usize=32;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error { InvalidJson, InvalidContract, UnsupportedVersion, SizeLimit, Deadline, Cancelled, Io }
impl Error { pub fn code(self)->&'static str { match self {Self::InvalidJson=>"invalid_json",Self::InvalidContract=>"invalid_contract",Self::UnsupportedVersion=>"unsupported_version",Self::SizeLimit=>"size_limit",Self::Deadline=>"deadline_exceeded",Self::Cancelled=>"cancelled",Self::Io=>"io_error"} } }
pub struct Budget { start:Instant, duration:Duration, cancelled:Arc<AtomicBool> }
impl Budget {
 pub fn new(duration:Duration,cancelled:Arc<AtomicBool>)->Self{Self{start:Instant::now(),duration,cancelled}}
 fn check(&self)->Result<(),Error>{if self.cancelled.load(Ordering::Acquire){Err(Error::Cancelled)}else if self.start.elapsed()>=self.duration{Err(Error::Deadline)}else{Ok(())}}
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits { pub max_file_bytes:u64,pub max_total_bytes:u64,pub max_files:u64,pub deadline_ms:u64 }
#[derive(Deserialize)]
#[serde(rename_all="lowercase")]
pub enum Language { Php, Python }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanInput { pub schema_version:String,pub request_id:String,pub targets:Vec<String>,pub languages:Vec<Language>,pub rule_pack_digest:String,pub limits:Limits }
#[derive(Deserialize)]
#[serde(rename_all="lowercase")]
pub enum Status { Complete, Partial, Failed, Unverified }
#[derive(Deserialize)]
#[serde(rename_all="lowercase")]
pub enum Severity { Info,Low,Medium,High,Critical }
#[derive(Deserialize)]
#[serde(rename_all="lowercase")]
pub enum Confidence { Low,Medium,High }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position { pub line:u32,pub column:u32 }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding { pub finding_id:String,pub rule_id:String,pub severity:Severity,pub confidence:Confidence,pub language:Language,pub path:String,pub start:Position,pub end:Position,pub explanation:String,pub remediation:String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic { pub code:DiagnosticCode,pub path:String,pub message:String }
#[derive(Deserialize)]
#[serde(rename_all="snake_case")]
pub enum DiagnosticCode { InvalidJson, InvalidContract, UnsupportedVersion, SizeLimit, DeadlineExceeded, Cancelled, ProviderUnavailable, IoError, SyntaxError, UnsupportedSyntax, FileLimit, FileSizeLimit, TotalSizeLimit, InternalError }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage { pub complete:bool,pub files_discovered:u64,pub files_analyzed:u64,pub files_skipped:u64,pub files_failed:u64,pub diagnostics:Vec<Diagnostic> }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanResult { pub schema_version:String,pub scan_id:String,pub source_digest:String,pub rule_pack_digest:String,pub engine_version:String,pub status:Status,pub findings:Vec<Finding>,pub coverage:Coverage }
// Reject duplicate keys before converting to typed models. serde_json's ordinary Value parser is last-wins.
struct Strict(Value);
impl<'de> Deserialize<'de> for Strict {
 fn deserialize<D:Deserializer<'de>>(d:D)->Result<Self,D::Error>{
  struct V;
  impl<'de> Visitor<'de> for V {
   type Value=Strict;
   fn expecting(&self,f:&mut fmt::Formatter)->fmt::Result{write!(f,"JSON without duplicate keys")}
   fn visit_bool<E:de::Error>(self,v:bool)->Result<Strict,E>{Ok(Strict(json!(v)))}
   fn visit_i64<E:de::Error>(self,v:i64)->Result<Strict,E>{Ok(Strict(json!(v)))}
   fn visit_u64<E:de::Error>(self,v:u64)->Result<Strict,E>{Ok(Strict(json!(v)))}
   fn visit_f64<E:de::Error>(self,v:f64)->Result<Strict,E>{if v.is_finite()&&v>=0.0&&v<=9_007_199_254_740_991.0&&v.fract()==0.0{Ok(Strict(json!(v as u64)))}else{Ok(Strict(json!(v)))}}
   fn visit_str<E:de::Error>(self,v:&str)->Result<Strict,E>{Ok(Strict(json!(v)))}
   fn visit_string<E:de::Error>(self,v:String)->Result<Strict,E>{Ok(Strict(Value::String(v)))}
   fn visit_unit<E:de::Error>(self)->Result<Strict,E>{Ok(Strict(Value::Null))}
   fn visit_seq<A:SeqAccess<'de>>(self,mut a:A)->Result<Strict,A::Error>{let mut v=Vec::new();while let Some(Strict(x))=a.next_element()?{if v.len()>=MAX_NODES{return Err(de::Error::custom("too complex"));}v.push(x);}Ok(Strict(Value::Array(v)))}
   fn visit_map<A:MapAccess<'de>>(self,mut a:A)->Result<Strict,A::Error>{let mut m=Map::new();while let Some((k,Strict(v)))=a.next_entry::<String,Strict>()?{if m.len()>=MAX_NODES{return Err(de::Error::custom("too complex"));}if m.contains_key(&k){return Err(de::Error::custom("duplicate key"));}m.insert(k,v);}Ok(Strict(Value::Object(m)))}
  }
  d.deserialize_any(V)
 }
}
fn bound(v:&Value,depth:usize,n:&mut usize,b:&Budget)->Result<(),Error>{
 b.check()?;*n+=1;if depth>MAX_DEPTH||*n>MAX_NODES{return Err(Error::SizeLimit);}
 match v {Value::Object(m)=>for x in m.values(){bound(x,depth+1,n,b)?},Value::Array(a)=>for x in a{bound(x,depth+1,n,b)?},_=>{}}
 Ok(())
}
fn require(ok:bool)->Result<(),Error>{if ok{Ok(())}else{Err(Error::InvalidContract)}}
fn within(n:u64,s:&Value,min:&str,max:&str)->bool{s[min].as_u64().is_none_or(|x|n>=x)&&s[max].as_u64().is_none_or(|x|n<=x)}
// Audited subset of JSON Schema used by the committed schemas. Fail closed on unsupported types.
fn schema(v:&Value,s:&Value,b:&Budget,patterns:&mut HashMap<String,Regex>)->Result<(),Error>{
 b.check()?;
 if let Some(c)=s.get("const"){return require(v==c);}
 if let Some(e)=s["enum"].as_array(){return require(e.contains(v));}
 match s["type"].as_str(){
 Some("object")=>{let m=v.as_object().ok_or(Error::InvalidContract)?;let props=s["properties"].as_object().ok_or(Error::InvalidContract)?;
  for k in s["required"].as_array().ok_or(Error::InvalidContract)?{require(m.contains_key(k.as_str().ok_or(Error::InvalidContract)?))?;}
  for (k,x) in m{schema(x,props.get(k).ok_or(Error::InvalidContract)?,b,patterns)?;}
 },
 Some("array")=>{let a=v.as_array().ok_or(Error::InvalidContract)?;require(within(a.len() as u64,s,"minItems","maxItems"))?;
  if s["uniqueItems"]==true {let mut seen=std::collections::HashSet::new();for x in a{require(seen.insert(x.to_string()))?;}}
  for x in a{schema(x,&s["items"],b,patterns)?;}
 },
 Some("string")=>{let x=v.as_str().ok_or(Error::InvalidContract)?;require(within(x.chars().count() as u64,s,"minLength","maxLength"))?;
  if let Some(p)=s["pattern"].as_str(){if !patterns.contains_key(p){patterns.insert(p.to_owned(),Regex::new(p).map_err(|_|Error::InvalidContract)?);}
   require(patterns[p].find(x).is_some_and(|m|m.start()==0&&m.end()==x.len()))?;}
 },
 Some("integer")=>{let n=v.as_u64().ok_or(Error::InvalidContract)?;require(within(n,s,"minimum","maximum"))?;},
 Some("boolean")=>require(v.is_boolean())?,
 _=>return Err(Error::InvalidContract)
 }
 Ok(())
}
fn path_ok(s:&str)->bool{s.split('/').all(|p|!p.is_empty()&&p!="."&&p!="..")}
fn input_semantics(i:&ScanInput)->Result<(),Error>{require(i.targets.iter().all(|p|path_ok(p))&&i.limits.max_file_bytes<=i.limits.max_total_bytes&&i.targets.len() as u64<=i.limits.max_files)}
fn result_semantics(r:&ScanResult,b:&Budget)->Result<(),Error>{
 let c=&r.coverage;
 require(c.files_discovered==c.files_analyzed+c.files_skipped+c.files_failed)?;
 require(c.complete==matches!(r.status,Status::Complete))?;
 match r.status{
 Status::Complete=>require(c.files_analyzed>0&&c.files_skipped==0&&c.files_failed==0&&c.diagnostics.is_empty())?,
 Status::Partial=>require(c.files_analyzed>0&&!c.diagnostics.is_empty())?,
 Status::Failed=>require(r.findings.is_empty()&&!c.diagnostics.is_empty())?,
 Status::Unverified=>require(r.findings.is_empty())?,
 }
 require(r.findings.is_empty()||c.files_analyzed>0)?;
 let mut ids=std::collections::HashSet::new();
 for f in &r.findings{b.check()?;require(ids.insert(&f.finding_id)&&path_ok(&f.path)&&(f.start.line,f.start.column)<=(f.end.line,f.end.column))?;}
 for d in &c.diagnostics{b.check()?;require(path_ok(&d.path))?;}
 Ok(())
}
pub fn validate_value(kind:&str,bytes:&[u8],b:&Budget)->Result<Value,Error>{
 b.check()?;if bytes.len()>MAX_BYTES{return Err(Error::SizeLimit);}
 let Strict(v)=serde_json::from_slice::<Strict>(bytes).map_err(|e|{let message=e.to_string();if message.starts_with("too complex")||message.starts_with("recursion limit exceeded"){Error::SizeLimit}else{Error::InvalidJson}})?;
 bound(&v,0,&mut 0,b)?;
 if v.get("schema_version").is_none(){return Err(Error::InvalidContract);}
 if v["schema_version"]!="1"{return Err(Error::UnsupportedVersion);}
 let raw=match kind{"input"=>include_str!("../../../contracts/input.schema.json"),"result"=>include_str!("../../../contracts/result.schema.json"),"baseline-input"=>include_str!("../../../contracts/baseline-input.schema.json"),_=>return Err(Error::InvalidContract)};
 let s:Value=serde_json::from_str(raw).map_err(|_|Error::InvalidContract)?;
 schema(&v,&s,b,&mut HashMap::new())?;
 match kind{"input"=>input_semantics(&serde_json::from_value(v.clone()).map_err(|_|Error::InvalidContract)?)?,"result"=>result_semantics(&serde_json::from_value(v.clone()).map_err(|_|Error::InvalidContract)?,b)?,"baseline-input"=>input_semantics(&serde_json::from_value(v["config"].clone()).map_err(|_|Error::InvalidContract)?)?,_=>unreachable!()}
 b.check()?;Ok(v)
}
pub fn validate(kind:&str,bytes:&[u8],b:&Budget)->Result<(),Error>{validate_value(kind,bytes,b).map(|_|())}
pub fn read_bounded(b:&Budget)->Result<Vec<u8>,Error>{
 b.check()?;let (tx,rx)=mpsc::sync_channel(1);
 std::thread::spawn(move||{let mut bytes=Vec::new();let r=io::stdin().take(MAX_BYTES as u64+1).read_to_end(&mut bytes).map(|_|bytes).map_err(|_|Error::Io);let _=tx.send(r);});
 rx.recv_timeout(b.duration.saturating_sub(b.start.elapsed())).map_err(|_|Error::Deadline)?
}
pub fn cli(kind:&str,cancel:bool)->i32{
 let flag=Arc::new(AtomicBool::new(cancel));let b=Budget::new(Duration::from_secs(2),flag);
 let outcome=(||{
  b.check()?;
  let bytes=read_bounded(&b)?;
  validate(kind,&bytes,&b)
 })();
 match outcome{Ok(())=>{println!("{}",json!({"schema_version":"1","status":"valid","kind":kind}));0},Err(e)=>{println!("{}",json!({"schema_version":"1","status":"error","code":e.code()}));2}}
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn cancellation_and_deadline(){let f=Arc::new(AtomicBool::new(false));let b=Budget::new(Duration::from_secs(1),f.clone());f.store(true,Ordering::Release);assert_eq!(validate("input",b"{}",&b),Err(Error::Cancelled));let b=Budget::new(Duration::ZERO,Arc::new(AtomicBool::new(false)));assert_eq!(validate("input",b"{}",&b),Err(Error::Deadline));}
 #[test]fn invalid_and_duplicate(){let b=Budget::new(Duration::from_secs(1),Arc::new(AtomicBool::new(false)));assert_eq!(validate("result",br#"{"schema_version":"1","schema_version":"1"}"#,&b),Err(Error::InvalidJson));assert_eq!(validate("result",br#"{"schema_version":"0"}"#,&b),Err(Error::UnsupportedVersion));}
}
