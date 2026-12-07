// SPDX-License-Identifier: Apache-2.0
//! C17 bounded TLS verification observations. Only syntactic candidates; no source execution.
use crate::files::{Language,SourceFile};
use cipherlint_parsers::{php,python};
use php::{AstNode,Failure,Span,Status};
use serde::Serialize;
use std::{collections::BTreeSet,sync::atomic::{AtomicBool,Ordering},time::Instant};
const MAX_OBSERVATIONS:usize=256;
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize)]
#[serde(rename_all="snake_case")]
pub enum State{Disabled,Enabled,Unknown}
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Observation{pub api:&'static str,pub option:&'static str,pub state:State,pub span:Span,pub test_suppressed:bool}
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Analysis{pub status:Status,pub observations:Vec<Observation>,pub unresolved:usize}
fn check(d:Instant,c:&AtomicBool)->Result<(),Failure>{if c.load(Ordering::Acquire){Err(Failure::Cancelled)}else if Instant::now()>=d{Err(Failure::Deadline)}else{Ok(())}}
struct Ast<'a>{source:&'a SourceFile,nodes:&'a[AstNode],children:Vec<Vec<usize>>}
impl<'a> Ast<'a>{
 fn text(&self,i:usize)->&'a str{let s=self.nodes[i].span;self.source.bytes.get(s.start_byte..s.end_byte).and_then(|b|std::str::from_utf8(b).ok()).unwrap_or("")}
 fn field(&self,i:usize,f:&str)->Option<usize>{self.children[i].iter().copied().find(|&j|self.nodes[j].field==Some(f))}
 fn named(&self,i:usize)->impl Iterator<Item=usize>+'_ {self.children[i].iter().copied().filter(move |&j|self.nodes[j].named&&self.nodes[j].kind!="comment")}
 fn suppressed(&self,i:usize)->bool{
  if !self.source.path.split('/').any(|p|p=="tests"||p=="test"){return false}
  let call=self.nodes[i].span;
  // An explicit, standalone annotation immediately before the direct call only.
  // Never infer suppression from a directory or filename alone.
  let Some(p)=self.nodes[i].parent else{return false};
  if self.nodes[p].kind!="expression_statement"{return false}
  let Some(parent)=self.nodes[p].parent else{return false};
  let siblings=&self.children[parent];
  let Some(pos)=siblings.iter().position(|&j|j==p)else{return false};
  if pos==0{return false}
  let prior=siblings[pos-1];let n=&self.nodes[prior];
  if n.kind!="comment"||n.span.end_line.checked_add(1)!=Some(call.start_line){return false}
  let marker=match self.source.language{Language::Php=>"// cipherlint: suppress-tls-test",Language::Python=>"# cipherlint: suppress-tls-test"};
  if self.text(prior).trim_end()!=marker{return false}
  let bytes=&self.source.bytes;
  let start=bytes[..n.span.start_byte].iter().rposition(|&b|b==b'\n').map_or(0,|j|j+1);
  bytes[start..n.span.start_byte].iter().all(|b|matches!(b,b' '|b'\t'))&&bytes[n.span.end_byte..call.start_byte].iter().all(|b|matches!(b,b' '|b'\t'|b'\r'|b'\n'))
 }
 fn python_verify(&self,i:usize)->Result<Option<usize>,()>{
  let args=self.field(i,"arguments").ok_or(())?;let mut keys=BTreeSet::new();let mut verify=None;let mut positional=0;let mut count=0;
  for j in self.named(args){count+=1;if count>32{return Err(())}
   match self.nodes[j].kind{
    "keyword_argument"=>{let key=self.field(j,"name").ok_or(())?;let value=self.field(j,"value").ok_or(())?;let name=self.text(key);if !keys.insert(name){return Err(())}if name=="verify"{verify=Some(value)}},
    "list_splat"|"dictionary_splat"|"generator_expression"=>return Err(()),
    _=>{if !keys.is_empty(){return Err(())}positional+=1;}
   }
  }
  // Only normal request shapes; positional verify or mixed duplicate arguments are not inferred.
  if positional>1{return Err(())}
  if positional==1&&keys.contains("url"){return Err(())}
  if positional==0&&!keys.contains("url"){return Err(())}
  Ok(verify)
 }
 fn php_args(&self,i:usize)->Option<Vec<usize>>{
  let args=self.field(i,"arguments")?;let mut result=Vec::new();
  for j in self.named(args){if self.nodes[j].kind!="argument"||result.len()>=3{return None}let mut a=self.named(j);let k=a.next()?;if a.next().is_some(){return None}result.push(k)}
  (result.len()==3).then_some(result)
 }
}
pub fn analyze(source:&SourceFile,d:Instant,c:&AtomicBool)->Result<Analysis,Failure>{
 check(d,c)?;let parsed=match source.language{Language::Php=>php::parse(&source.bytes,d,c),Language::Python=>python::parse(&source.bytes,d,c)}?;
 if parsed.status!=Status::Parsed{return Ok(Analysis{status:parsed.status,observations:vec![],unresolved:0})}
 let mut children=vec![Vec::new();parsed.nodes.len()];
 for(i,n)in parsed.nodes.iter().enumerate(){check(d,c)?;if let Some(p)=n.parent{children[p].push(i)}}
 let ast=Ast{source,nodes:&parsed.nodes,children};
 // Admit one exact top-level requests import, optionally with one alias.
 // Multiple/conflicting/unsupported requests imports are unresolved rather
 // than silently treated as an absence of TLS candidates.
 let mut binding="requests";let mut import=None;let mut shadowed=false;let mut unsupported_import=false;
 if source.language==Language::Python{
  for(i,n)in ast.nodes.iter().enumerate(){check(d,c)?;
   if !matches!(n.kind,"import_statement"|"import_from_statement"){continue}
   if !ast.text(i).split(|ch:char|!ch.is_ascii_alphanumeric()&&ch!='_').any(|w|w=="requests"){continue}
   let words:Vec<_>=ast.text(i).split_ascii_whitespace().collect();
   let alias=match words.as_slice(){
    ["import","requests"]=>Some("requests"),
    ["import","requests","as",name] if name.as_bytes().first().is_some_and(|b|b.is_ascii_alphabetic()||*b==b'_')&&name.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_')=>Some(*name),
    _=>None
   };
   if n.kind=="import_statement"&&n.parent==Some(0)&&import.is_none()&&alias.is_some(){binding=alias.unwrap();import=Some(n.span)}
   else{shadowed=true;unsupported_import=true}
  }
 }
 let method=|i:usize|->Option<&'static str>{
  if ast.nodes[i].kind!="attribute"{return None}
  let object=ast.field(i,"object")?;let name=ast.field(i,"attribute")?;
  if ast.nodes[object].kind!="identifier"||ast.text(object)!=binding{return None}
  match ast.text(name){"get"=>Some("requests.get"),"post"=>Some("requests.post"),_=>None}
 };
 for(i,n)in ast.nodes.iter().enumerate(){check(d,c)?;
  if source.language==Language::Python{
   if n.kind=="identifier"&&ast.text(i)==binding{
    let in_import=import.is_some_and(|s|n.span.start_byte>=s.start_byte&&n.span.end_byte<=s.end_byte);
    if in_import{continue}
    let allowed=n.parent.is_some_and(|p|{
     n.field==Some("object")&&method(p).is_some()&&ast.nodes[p].parent.is_some_and(|j|ast.nodes[j].kind=="call"&&ast.nodes[p].field==Some("function"))
    });
    if !allowed{shadowed=true}
   }
  }else if n.kind=="function_definition"&&ast.field(i,"name").is_some_and(|j|ast.text(j).eq_ignore_ascii_case("curl_setopt")){shadowed=true}
 }
 // An escaped known module, or an unsupported import, is a coverage gap
 // even when there is no recognizable direct call.
 let(mut observations,mut unresolved)=(Vec::new(),usize::from(unsupported_import||source.language==Language::Python&&import.is_some()&&shadowed));
 for(i,n)in ast.nodes.iter().enumerate(){check(d,c)?;
  if !matches!(n.kind,"call"|"function_call_expression"){continue}
  let Some(fun)=ast.field(i,"function")else{continue};
  let (api,option,value,state)=match source.language{
   Language::Python=>{
    let Some(api)=method(fun)else{continue};
    if shadowed||!import.is_some_and(|s|s.end_byte<=n.span.start_byte){unresolved+=1;continue}
    let v=match ast.python_verify(i){Ok(Some(v))=>v,Ok(None)=>continue,Err(())=>{unresolved+=1;continue}};
    let state=match ast.text(v){"False" if ast.nodes[v].kind=="false"=>State::Disabled,"True" if ast.nodes[v].kind=="true"=>State::Enabled,_=>State::Unknown};
    (api,"verify",v,state)
   },
   Language::Php=>{
    if !ast.text(fun).trim_start_matches('\\').eq_ignore_ascii_case("curl_setopt"){continue}
    if shadowed{unresolved+=1;continue}
    let Some(a)=ast.php_args(i)else{unresolved+=1;continue};
    let option=match ast.text(a[1]){
     "CURLOPT_SSL_VERIFYPEER"=>"peer","CURLOPT_SSL_VERIFYHOST"=>"host",
     x if x.starts_with("CURLOPT_")&&ast.nodes[a[1]].kind=="name"=>continue,
     _=>{unresolved+=1;continue}
    };
    let v=a[2];let spelling=ast.text(v).to_ascii_lowercase();
    let state=match (option,ast.nodes[v].kind,spelling.as_str()){
     (_,"boolean","false")|(_,"integer","0")=>State::Disabled,
     ("peer","boolean","true")|("peer","integer","1")|("host","integer","2")=>State::Enabled,
     _=>State::Unknown
    };
    ("curl_setopt",option,v,state)
   }
  };
  if state==State::Unknown{unresolved+=1}
  if observations.len()>=MAX_OBSERVATIONS{return Ok(Analysis{status:Status::ResourceLimit,observations:vec![],unresolved:0})}
  observations.push(Observation{api,option,state,span:ast.nodes[value].span,test_suppressed:state==State::Disabled&&ast.suppressed(i)});
 }
 check(d,c)?;Ok(Analysis{status:Status::Parsed,observations,unresolved})
}
