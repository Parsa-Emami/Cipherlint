// SPDX-License-Identifier: Apache-2.0
//! C16 bounded direct-assignment context candidates. No execution, no source material in results.
use crate::files::{Language,SourceFile};
use cipherlint_parsers::{php,python};
use php::{AstNode,Failure,Span,Status};
use serde::Serialize;
use std::{sync::atomic::{AtomicBool,Ordering},time::Instant};

pub const MAX_OBSERVATIONS:usize=256;
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize)]
#[serde(rename_all="snake_case")]
pub enum Context { PasswordStorage, FileChecksum, Unknown }
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize)]
#[serde(rename_all="snake_case")]
pub enum Primitive { FastHash, Pbkdf2, PasswordKdf }
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Observation { pub context:Context, pub primitive:Primitive, pub api:&'static str, pub span:Span, #[serde(skip_serializing_if="Option::is_none")] pub iterations:Option<u32> }
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Analysis { pub status:Status, pub observations:Vec<Observation>, pub unresolved:usize }
fn check(d:Instant,c:&AtomicBool)->Result<(),Failure>{
 if c.load(Ordering::Acquire){Err(Failure::Cancelled)}else if Instant::now()>=d{Err(Failure::Deadline)}else{Ok(())}
}
struct Ast<'a>{source:&'a SourceFile,nodes:&'a [AstNode],children:Vec<Vec<usize>>}
impl<'a> Ast<'a>{
 fn text(&self,i:usize)->&'a str{let s=self.nodes[i].span;self.source.bytes.get(s.start_byte..s.end_byte).and_then(|b|std::str::from_utf8(b).ok()).unwrap_or("")}
 fn field(&self,i:usize,f:&str)->Option<usize>{self.children[i].iter().copied().find(|&j|self.nodes[j].field==Some(f))}
 fn named(&self,i:usize)->impl Iterator<Item=usize>+'_ {self.children[i].iter().copied().filter(|&j|self.nodes[j].named&&self.nodes[j].kind!="comment")}
 fn args(&self,i:usize)->Option<Vec<usize>>{
  let a=self.field(i,"arguments")?;let mut out=Vec::new();
  for j in self.named(a){if out.len()>=8{return None}
   if self.nodes[j].kind=="argument"{let mut inner=self.named(j);let k=inner.next()?;if inner.next().is_some(){return None}out.push(k)}
   else if matches!(self.nodes[j].kind,"keyword_argument"|"list_splat"|"dictionary_splat"|"generator_expression"){return None}
   else{out.push(j)}
  }Some(out)
 }
 fn context(&self,l:usize)->Context{
  if !matches!(self.nodes[l].kind,"identifier"|"variable_name"){return Context::Unknown}
  match self.text(l).trim_start_matches('$'){
   "password_hash"|"stored_password_hash"|"password_digest"|"credential_hash"=>Context::PasswordStorage,
   "checksum"|"file_checksum"|"file_digest"=>Context::FileChecksum,
   _=>Context::Unknown
  }
 }
 fn password_input(&self,i:usize)->bool{
  matches!(self.nodes[i].kind,"identifier"|"variable_name")&&matches!(self.text(i).trim_start_matches('$'),"password"|"passwd"|"plain_password"|"user_password")
 }
 fn candidate(&self,i:usize)->Option<(&'static str,Primitive,usize,Option<usize>)>{
  if !matches!(self.nodes[i].kind,"call"|"function_call_expression"){return None}
  let f=self.field(i,"function")?;
  // Python digest conversion is accepted only as a zero-argument direct wrapper.
  if self.source.language==Language::Python&&self.nodes[f].kind=="attribute"{
   if let Some(attr)=self.field(f,"attribute"){
    if matches!(self.text(attr),"digest"|"hexdigest")&&self.args(i)?.is_empty(){
     let inner=self.field(f,"object")?;
     if !matches!(self.nodes[inner].kind,"call"){return None}
     return self.direct(inner)
    }
   }
  }
  self.direct(i)
 }
 fn direct(&self,i:usize)->Option<(&'static str,Primitive,usize,Option<usize>)>{
  if !matches!(self.nodes[i].kind,"call"|"function_call_expression"){return None}
  let f=self.field(i,"function")?;let a=self.args(i)?;
  let raw=self.text(f);let normalized=if self.source.language==Language::Php{raw.trim_start_matches('\\').to_ascii_lowercase()}else{raw.to_owned()};
  let (api,primitive,arg,iterations)=match (self.source.language,normalized.as_str()){
   (Language::Php,"md5")=>("md5",Primitive::FastHash,0,None),
   (Language::Php,"sha1")=>("sha1",Primitive::FastHash,0,None),
   (Language::Php,"hash")=>("hash",Primitive::FastHash,1,None),
   (Language::Php,"hash_hmac")=>("hash_hmac",Primitive::FastHash,1,None),
   (Language::Php,"hash_pbkdf2")=>("hash_pbkdf2",Primitive::Pbkdf2,1,Some(3)),
   (Language::Php,"password_hash")=>("password_hash",Primitive::PasswordKdf,0,None),
   (Language::Python,"hashlib.md5")=>("hashlib.md5",Primitive::FastHash,0,None),
   (Language::Python,"hashlib.sha1")=>("hashlib.sha1",Primitive::FastHash,0,None),
   (Language::Python,"hashlib.sha256")=>("hashlib.sha256",Primitive::FastHash,0,None),
   (Language::Python,"hashlib.sha512")=>("hashlib.sha512",Primitive::FastHash,0,None),
   (Language::Python,"hashlib.new")=>("hashlib.new",Primitive::FastHash,1,None),
   (Language::Python,"hashlib.pbkdf2_hmac")=>("hashlib.pbkdf2_hmac",Primitive::Pbkdf2,1,Some(3)),
   _=>return None
  };
  if iterations.is_some_and(|j|a.get(j).is_none()){return None}
  if matches!(api,"hash"|"hash_hmac"|"hashlib.new"|"hash_pbkdf2"|"hashlib.pbkdf2_hmac"){
   let algorithm=*a.first()?;
   if self.nodes[algorithm].kind!="string"&&self.nodes[algorithm].kind!="encapsed_string"{return None}
   if !matches!(self.text(algorithm),"'md5'"|"\"md5\""|"'sha1'"|"\"sha1\""|"'sha256'"|"\"sha256\""|"'sha512'"|"\"sha512\""){return None}
  }
  Some((api,primitive,*a.get(arg)?,iterations.and_then(|j|a.get(j).copied())))
 }
}
pub fn analyze(source:&SourceFile,d:Instant,c:&AtomicBool)->Result<Analysis,Failure>{
 check(d,c)?;
 let parsed=match source.language{Language::Php=>php::parse(&source.bytes,d,c),Language::Python=>python::parse(&source.bytes,d,c)}?;
 if parsed.status!=Status::Parsed{return Ok(Analysis{status:parsed.status,observations:vec![],unresolved:0})}
 let mut children=vec![Vec::new();parsed.nodes.len()];
 for(i,n)in parsed.nodes.iter().enumerate(){check(d,c)?;if let Some(p)=n.parent{children[p].push(i)}}
 let ast=Ast{source,nodes:&parsed.nodes,children};
 let mut import_end=None;let mut shadowed=false;
 for(i,n)in ast.nodes.iter().enumerate(){check(d,c)?;
  if source.language==Language::Python{
   if n.kind=="import_statement"&&n.parent==Some(0)&&ast.text(i)=="import hashlib"{import_end=Some(n.span.end_byte);}
   else if matches!(n.kind,"import_statement"|"import_from_statement")&&ast.text(i).split(|ch:char|!ch.is_ascii_alphanumeric()&&ch!='_').any(|w|w=="hashlib"){shadowed=true;}
   // A direct import or direct supported receiver is the only accepted use of
   // the module identifier. Alias escape, tuple/loop rebinding, passing the
   // module to another call, and other lexical uses invalidate the candidate.
   if n.kind=="identifier"&&ast.text(i)=="hashlib"{
    let allowed=n.parent.is_some_and(|p|{
     let parent=&ast.nodes[p];
     if parent.kind=="dotted_name"{return parent.parent.is_some_and(|j|ast.nodes[j].kind=="import_statement"&&ast.nodes[j].parent==Some(0)&&ast.text(j)=="import hashlib")}
     if parent.kind!="attribute"||n.field!=Some("object"){return false}
     parent.parent.is_some_and(|j|ast.nodes[j].kind=="call"&&parent.field==Some("function")&&matches!(ast.text(p),"hashlib.md5"|"hashlib.sha1"|"hashlib.sha256"|"hashlib.sha512"|"hashlib.new"|"hashlib.pbkdf2_hmac"))
    });
    if !allowed{shadowed=true}
   }
   if matches!(n.kind,"assignment"|"augmented_assignment")&&ast.field(i,"left").is_some_and(|j|{let x=ast.text(j);x=="hashlib"||x.starts_with("hashlib.")}){shadowed=true}
   if n.kind=="function_definition"&&ast.field(i,"name").is_some_and(|j|ast.text(j)=="hashlib"){shadowed=true}
  }else if n.kind=="function_definition"&&ast.field(i,"name").is_some_and(|j|matches!(ast.text(j).to_ascii_lowercase().as_str(),"md5"|"sha1"|"hash"|"hash_hmac"|"hash_pbkdf2"|"password_hash")){shadowed=true}
 }
 let mut observations=Vec::new();let mut unresolved=0;
 for(i,n)in ast.nodes.iter().enumerate(){check(d,c)?;
  if !matches!(n.kind,"assignment"|"assignment_expression"){continue}
  let (Some(l),Some(r))=(ast.field(i,"left"),ast.field(i,"right"))else{continue};
  let context=ast.context(l);if context==Context::Unknown{continue}
  // Explicit targets outside the direct module-level subset are unresolved.
  if !n.parent.is_some_and(|p|ast.nodes[p].kind=="expression_statement"&&ast.nodes[p].parent==Some(0)){unresolved+=1;continue}
  let Some((api,primitive,arg,iterations))=ast.candidate(r)else{unresolved+=1;continue};
  if shadowed||source.language==Language::Python&&!import_end.is_some_and(|end|end<=n.span.start_byte){unresolved+=1;continue}
  // Names are contextual hints, never proof of password database persistence.
  if context==Context::PasswordStorage&&!ast.password_input(arg)||context==Context::FileChecksum&&ast.password_input(arg){unresolved+=1;continue}
  let iterations=iterations.and_then(|j|if ast.nodes[j].kind=="integer"{ast.text(j).parse::<u32>().ok()}else{None});
  if primitive==Primitive::Pbkdf2&&iterations.is_none(){unresolved+=1;}
  if observations.len()>=MAX_OBSERVATIONS{return Ok(Analysis{status:Status::ResourceLimit,observations:vec![],unresolved:0})}
  observations.push(Observation{context,primitive,api,span:ast.nodes[r].span,iterations});
 }
 check(d,c)?;
 Ok(Analysis{status:Status::Parsed,observations,unresolved})
}
