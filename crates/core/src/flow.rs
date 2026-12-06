// SPDX-License-Identifier: Apache-2.0
//! C12: bounded, conservative straight-line intraprocedural provenance.
//! No interpreter, callee identity proof, literal bytes or cross-scope propagation.
use crate::{files::{Language,SourceFile},ir::{self,Fact,ValueKind}};
use cipherlint_parsers::{php,python};
use php::{AstNode,Failure,Span,Status};
use serde::{Serialize,Deserialize};
use std::{collections::{BTreeMap,BTreeSet},sync::atomic::{AtomicBool,Ordering},time::Instant};
pub const MAX_BINDINGS:usize=1024;
pub const MAX_HOPS:u8=16;
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum OriginKind{Unknown,Literal,EntropyCandidate,CallCandidate,Api}
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Summary{None,Entropy,Hash,Cipher}
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Origin{pub kind:OriginKind,pub spans:Vec<Span>,pub hops:u8,pub summary:Summary}
impl Origin{
 fn unknown()->Self{Self{kind:OriginKind::Unknown,spans:vec![],hops:0,summary:Summary::None}}
 fn at(kind:OriginKind,span:Span,summary:Summary)->Self{Self{kind,spans:vec![span],hops:0,summary}}
 fn through(mut self)->Self{if self.kind==OriginKind::Unknown||self.hops>=MAX_HOPS{return Self::unknown()}self.hops+=1;self}
}
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct FlowFact{pub fact:Fact,pub origin:Origin}
#[derive(Debug,PartialEq,Eq,Serialize)]
pub struct FlowResult{pub status:Status,pub facts:Vec<FlowFact>,pub unknown_calls:usize}
type Env<'a>=BTreeMap<&'a str,Origin>;
struct Analysis<'a>{
 source:&'a SourceFile,nodes:&'a [AstNode],children:Vec<Vec<usize>>,
 shadowed:BTreeSet<&'a str>,deadline:Instant,cancel:&'a AtomicBool,
}
fn check(deadline:Instant,cancel:&AtomicBool)->Result<(),Failure>{if cancel.load(Ordering::Acquire){Err(Failure::Cancelled)}else if Instant::now()>=deadline{Err(Failure::Deadline)}else{Ok(())}}
fn is_call(k:&str)->bool{matches!(k,"call"|"function_call_expression")}
fn is_assignment(k:&str)->bool{matches!(k,"assignment"|"assignment_expression")}
fn literal(k:&str)->bool{matches!(k,"string"|"encapsed_string"|"integer"|"float"|"true"|"false"|"boolean"|"null"|"none")}
fn variable(k:&str)->bool{matches!(k,"identifier"|"variable_name")}
impl<'a> Analysis<'a>{
 fn lex(&self,i:usize)->&'a str{let s=self.nodes[i].span;std::str::from_utf8(&self.source.bytes[s.start_byte..s.end_byte]).unwrap_or("")}
 fn field(&self,i:usize,f:&str)->Option<usize>{self.children[i].iter().copied().find(|&j|self.nodes[j].field==Some(f))}
 fn named(&self,i:usize)->impl Iterator<Item=usize>+'_ {self.children[i].iter().copied().filter(|&j|self.nodes[j].named&&self.nodes[j].kind!="comment")}
 fn one(&self,i:usize)->Option<usize>{let mut n=self.named(i);let j=n.next()?;n.next().is_none().then_some(j)}
 fn call_name(&self,i:usize)->Option<String>{let fun=self.field(i,"function")?;let s=self.lex(fun);let root=s.trim_start_matches('\\').split('.').next()?;if self.shadowed.contains(root)||self.source.language==Language::Php&&self.shadowed.iter().any(|x|x.eq_ignore_ascii_case(root)){return None}
  Some(if self.source.language==Language::Php{s.trim_start_matches('\\').to_ascii_lowercase()}else{s.to_owned()})
 }
 // Arguments must be side-effect-free syntax: no nested calls, mutation, splats or dynamic evaluation.
 fn simple_arg(&self,i:usize)->bool{
  let n=&self.nodes[i];if literal(n.kind)||variable(n.kind){return true}
  if self.source.language==Language::Php&&n.kind=="name"{return true}
  if n.kind=="attribute"{return self.named(i).all(|j|self.nodes[j].kind=="identifier")}
  if n.kind=="argument"{return self.one(i).is_some_and(|j|self.simple_arg(j))}
  if n.kind=="keyword_argument"{return self.field(i,"value").is_some_and(|j|self.simple_arg(j))}
  false
 }
 fn simple_call(&self,i:usize)->bool{is_call(self.nodes[i].kind)&&self.field(i,"arguments").is_some_and(|j|self.named(j).all(|k|self.simple_arg(k)))}
 fn summary(&self,i:usize)->Summary{
  if !self.simple_call(i){return Summary::None}
  let Some(name)=self.call_name(i)else{return Summary::None};
  match (self.source.language,name.as_str()){
   (Language::Php,"random_bytes"|"random_int"|"rand"|"mt_rand")|(Language::Python,"random.getrandbits"|"random.randint"|"secrets.token_bytes"|"os.urandom")=>Summary::Entropy,
   (Language::Php,"hash"|"hash_hmac")|(Language::Python,"hashlib.new"|"hashlib.md5"|"hashlib.sha256")=>Summary::Hash,
   (Language::Php,"openssl_encrypt"|"openssl_decrypt")|(Language::Python,"AES.new"|"AESGCM")=>Summary::Cipher,
   _=>Summary::None
  }
 }
 fn value(&self,i:usize,env:&Env<'a>)->Origin{
  let n=&self.nodes[i];if literal(n.kind){return Origin::at(OriginKind::Literal,n.span,Summary::None)}
  if variable(n.kind){return env.get(self.lex(i)).cloned().unwrap_or_else(Origin::unknown)}
  let s=self.summary(i);
  if s!=Summary::None{return Origin::at(if s==Summary::Entropy{OriginKind::EntropyCandidate}else{OriginKind::CallCandidate},n.span,s)}
  Origin::unknown()
 }
 fn mark(&self,i:usize,facts:&mut [FlowFact],env:&Env<'a>){
  if !self.simple_call(i)||self.call_name(i).is_none(){return}
  let call=self.nodes[i].span;
  let start=facts.partition_point(|f|f.fact.call_span.start_byte<call.start_byte);
  for item in facts[start..].iter_mut().take_while(|f|f.fact.call_span.start_byte==call.start_byte){
   if item.fact.call_span!=call{continue}
   let f=&item.fact;
   item.origin=match f.value_kind{
    ValueKind::Literal=>Origin::at(OriginKind::Literal,f.span,Summary::None),
    ValueKind::Reference=>{let s=std::str::from_utf8(&self.source.bytes[f.span.start_byte..f.span.end_byte]).unwrap_or("");env.get(s).cloned().unwrap_or_else(Origin::unknown)},
    ValueKind::Api=>{let s=self.summary(i);if s==Summary::Entropy{Origin::at(OriginKind::EntropyCandidate,call,s)}else{Origin::at(OriginKind::Api,f.span,s)}},
    _=>Origin::unknown()
   };
  }
 }
 fn body(&self,body:usize,facts:&mut [FlowFact])->Result<bool,Failure>{
  let mut env=Env::new();
  for i in self.named(body){check(self.deadline,self.cancel)?;
   let k=self.nodes[i].kind;
   if matches!(k,"php_tag"|"php_end_tag"|"pass_statement"|"empty_statement"){continue}
   if matches!(k,"import_statement"|"import_from_statement"|"function_definition"){env.clear();continue}
   let expr=if matches!(k,"expression_statement"|"return_statement"){self.one(i)}else{None};
   let Some(e)=expr else{env.clear();if k=="return_statement"{break}continue};
   if is_assignment(self.nodes[e].kind){
    let (Some(left),Some(right))=(self.field(e,"left"),self.field(e,"right"))else{env.clear();continue};
    if !variable(self.nodes[left].kind){env.clear();continue}
    let mut origin=self.value(right,&env);
    if is_call(self.nodes[right].kind){self.mark(right,facts,&env);if self.summary(right)==Summary::None{env.clear();origin=Origin::unknown();}}
    else if !literal(self.nodes[right].kind)&&!variable(self.nodes[right].kind){env.clear();origin=Origin::unknown();}
    if env.len()>=MAX_BINDINGS&&!env.contains_key(self.lex(left)){return Ok(false)}
    env.insert(self.lex(left),origin.through());
   }else if is_call(self.nodes[e].kind){
    self.mark(e,facts,&env);
    if self.summary(e)==Summary::None{env.clear()}
   }else{env.clear();}
   if k=="return_statement"{break}
  }
  Ok(true)
 }
}
pub fn analyze(source:&SourceFile,deadline:Instant,cancel:&AtomicBool)->Result<FlowResult,Failure>{
 let parsed=match source.language{Language::Php=>php::parse(&source.bytes,deadline,cancel),Language::Python=>python::parse(&source.bytes,deadline,cancel)}?;
 let ir=ir::lower_parsed(source,&parsed,deadline,cancel)?;
 if ir.status!=Status::Parsed{return Ok(FlowResult{status:ir.status,facts:vec![],unknown_calls:0})}
 let nodes=&parsed.nodes;let mut children=vec![Vec::new();nodes.len()];
 for(i,n)in nodes.iter().enumerate(){check(deadline,cancel)?;if let Some(p)=n.parent{children[p].push(i);}}
 let mut a=Analysis{source,nodes,children,shadowed:BTreeSet::new(),deadline,cancel};
 // File-wide overapproximation of lexical shadowing; never claim import identity.
 let mut shadowed=BTreeSet::new();
 for(i,n)in nodes.iter().enumerate(){check(deadline,cancel)?;
  if is_assignment(n.kind)||matches!(n.kind,"augmented_assignment"|"augmented_assignment_expression"|"for_statement"|"for_in_clause"){
   if let Some(j)=a.field(i,"left"){let mut todo=vec![j];while let Some(k)=todo.pop(){check(deadline,cancel)?;if variable(nodes[k].kind){shadowed.insert(a.lex(k));}todo.extend(a.children[k].iter().copied());}}
  }
  if n.kind=="function_definition"{if let Some(j)=a.field(i,"name"){shadowed.insert(a.lex(j));}}
  if matches!(n.kind,"parameters"|"formal_parameters"|"import_from_statement"|"aliased_import"){
   let mut todo=vec![i];while let Some(j)=todo.pop(){check(deadline,cancel)?;if variable(nodes[j].kind)||nodes[j].kind=="name"{shadowed.insert(a.lex(j));}todo.extend(a.children[j].iter().copied());}
  }
 }
 a.shadowed=shadowed;
 let mut facts:Vec<_>=ir.facts.into_iter().map(|fact|FlowFact{fact,origin:Origin::unknown()}).collect();
 if !a.body(0,&mut facts)?{return Ok(FlowResult{status:Status::ResourceLimit,facts:vec![],unknown_calls:0})}
 for(i,n)in nodes.iter().enumerate(){check(deadline,cancel)?;if n.kind=="function_definition"{if let Some(body)=a.field(i,"body"){if !a.body(body,&mut facts)?{return Ok(FlowResult{status:Status::ResourceLimit,facts:vec![],unknown_calls:0})}}}}
 check(deadline,cancel)?;Ok(FlowResult{status:Status::Parsed,facts,unknown_calls:ir.unknown_calls})
}
