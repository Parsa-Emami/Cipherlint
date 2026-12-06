// SPDX-License-Identifier: Apache-2.0
//! C11 syntactic CryptoIR candidates, not semantic resolution or findings.
use crate::files::{Language,SourceFile};
use cipherlint_parsers::{php,python};
use php::{AstNode,Failure,Span,Status};
use serde::{Serialize,Deserialize};
use std::{collections::BTreeSet,sync::atomic::{AtomicBool,Ordering},time::Instant};
const MAX_FACTS:usize=4096;
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Role{Algorithm,Key,Nonce,Entropy,Tls}
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize)]
#[serde(rename_all="snake_case")]
pub enum ValueKind{Literal,Reference,Call,Expression,Api}
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Fact{pub api:&'static str,pub role:Role,pub value_kind:ValueKind,pub span:Span,pub call_span:Span}
#[derive(Debug,PartialEq,Eq,Serialize)]
pub struct Lowered{pub status:Status,pub facts:Vec<Fact>,pub unknown_calls:usize}
fn check(deadline:Instant,cancel:&AtomicBool)->Result<(),Failure>{if cancel.load(Ordering::Acquire){Err(Failure::Cancelled)}else if Instant::now()>=deadline{Err(Failure::Deadline)}else{Ok(())}}
fn lex<'a>(source:&'a [u8],node:&AstNode)->&'a str{source.get(node.span.start_byte..node.span.end_byte).and_then(|b|std::str::from_utf8(b).ok()).unwrap_or("")}
fn kind(n:&AstNode)->ValueKind{match n.kind{"string"|"encapsed_string"|"integer"|"float"|"true"|"false"|"boolean"|"null"|"none"=>ValueKind::Literal,"variable_name"|"identifier"|"name"|"attribute"|"qualified_name"=>ValueKind::Reference,"call"|"function_call_expression"=>ValueKind::Call,_=>ValueKind::Expression}}
fn push(facts:&mut Vec<Fact>,api:&'static str,role:Role,node:&AstNode,call:&AstNode,implicit:bool)->bool{
 if facts.len()>=MAX_FACTS{return false}
 facts.push(Fact{api,role,value_kind:if implicit{ValueKind::Api}else{kind(node)},span:node.span,call_span:call.span});true
}
fn named<'a>(nodes:&'a [AstNode],children:&'a [Vec<usize>],i:usize)->impl Iterator<Item=usize>+'a{children[i].iter().copied().filter(move |&j|nodes[j].named&&nodes[j].kind!="comment")}
pub fn lower(source:&SourceFile,deadline:Instant,cancel:&AtomicBool)->Result<Lowered,Failure>{
 let parsed=match source.language{Language::Php=>php::parse(&source.bytes,deadline,cancel),Language::Python=>python::parse(&source.bytes,deadline,cancel)}?;
 if parsed.status!=Status::Parsed{return Ok(Lowered{status:parsed.status,facts:vec![],unknown_calls:0})}
 lower_parsed(source,&parsed,deadline,cancel)
}
pub(crate) fn lower_parsed(source:&SourceFile,parsed:&php::Parsed,deadline:Instant,cancel:&AtomicBool)->Result<Lowered,Failure>{
 check(deadline,cancel)?;
 if parsed.status!=Status::Parsed{return Ok(Lowered{status:parsed.status,facts:vec![],unknown_calls:0})}
 let nodes=&parsed.nodes;let mut children=vec![Vec::new();nodes.len()];
 for(i,n)in nodes.iter().enumerate(){if let Some(p)=n.parent{children[p].push(i);}}
 let(mut facts,mut unknown_calls)=(Vec::new(),0);
 for(i,call)in nodes.iter().enumerate(){check(deadline,cancel)?;
  if !matches!(call.kind,"function_call_expression"|"call"){continue}
  let Some(fun)=children[i].iter().copied().find(|&j|nodes[j].field==Some("function"))else{unknown_calls+=1;continue};
  let Some(args)=children[i].iter().copied().find(|&j|nodes[j].field==Some("arguments"))else{unknown_calls+=1;continue};
  let spelling=lex(&source.bytes,&nodes[fun]);let normalized=if source.language==Language::Php{spelling.trim_start_matches('\\').to_ascii_lowercase()}else{spelling.to_owned()};
  // Names are fixed table entries; never export arbitrary callee names or literal values.
  let api=match (source.language,normalized.as_str()){
   (Language::Php,"openssl_encrypt")=>"openssl_encrypt",(Language::Php,"openssl_decrypt")=>"openssl_decrypt",
   (Language::Php,"random_bytes")=>"random_bytes",(Language::Php,"random_int")=>"random_int",(Language::Php,"rand")=>"rand",(Language::Php,"mt_rand")=>"mt_rand",
   (Language::Php,"hash")=>"hash",(Language::Php,"hash_hmac")=>"hash_hmac",(Language::Php,"curl_setopt")=>"curl_setopt",
   (Language::Python,"random.getrandbits")=>"random.getrandbits",(Language::Python,"random.randint")=>"random.randint",(Language::Python,"random.randbytes")=>"random.randbytes",
   (Language::Python,"secrets.token_bytes")=>"secrets.token_bytes",(Language::Python,"os.urandom")=>"os.urandom",
   (Language::Python,"hashlib.new")=>"hashlib.new",(Language::Python,"hashlib.md5")=>"hashlib.md5",(Language::Python,"hashlib.sha256")=>"hashlib.sha256",
   (Language::Python,"AES.new")=>"AES.new",(Language::Python,"AESGCM")=>"AESGCM",
   (Language::Python,"requests.get")=>"requests.get",(Language::Python,"requests.post")=>"requests.post",
   _=>{unknown_calls+=1;continue}
  };
  let mut positional=Vec::new();let mut keywords=Vec::new();let mut keyword_names=BTreeSet::new();let mut ambiguous=false;
  for j in named(nodes,&children,args){check(deadline,cancel)?;
   let n=&nodes[j];
   if n.kind=="keyword_argument"{
    let key=children[j].iter().copied().find(|&k|nodes[k].field==Some("name"));
    let value=children[j].iter().copied().find(|&k|nodes[k].field==Some("value"));
    if let(Some(k),Some(v))=(key,value){let name=lex(&source.bytes,&nodes[k]);if !keyword_names.insert(name){ambiguous=true}keywords.push((name,v));}else{ambiguous=true}
   }else if n.kind=="argument"{
    let inner:Vec<_>=named(nodes,&children,j).collect();
    // PHP named/unpacked arguments cannot be assigned by positional index.
    if inner.len()==1{positional.push(inner[0]);}else{ambiguous=true}
   }else if matches!(n.kind,"list_splat"|"dictionary_splat"|"generator_expression"){ambiguous=true}
   else{positional.push(j);}
  }
  if ambiguous||match api{"AESGCM"=>!positional.is_empty()&&keywords.iter().any(|(k,_)|*k=="key"),"AES.new"=>keywords.iter().any(|(k,_)|(*k=="key"&&!positional.is_empty())||(*k=="mode"&&positional.len()>1)),"hashlib.new"=>!positional.is_empty()&&keywords.iter().any(|(k,_)|*k=="name"),_=>false}{unknown_calls+=1;continue}
  let mut add=|role:Role,index:Option<usize>,kw:Option<&str>|->bool{
   let selected=kw.and_then(|name|keywords.iter().find(|(k,_)|*k==name).map(|(_,j)|*j)).or_else(||index.and_then(|i|positional.get(i).copied()));
   selected.is_none_or(|j|push(&mut facts,api,role,&nodes[j],call,false))
  };
  let ok=match api{
   "openssl_encrypt"|"openssl_decrypt"=>add(Role::Algorithm,Some(1),None)&&add(Role::Key,Some(2),None)&&add(Role::Nonce,Some(4),None),
   "hash"=>add(Role::Algorithm,Some(0),None),
   "hash_hmac"=>add(Role::Algorithm,Some(0),None)&&add(Role::Key,Some(2),None),
   "curl_setopt"=>{if positional.get(1).is_some_and(|&j|matches!(lex(&source.bytes,&nodes[j]),"CURLOPT_SSL_VERIFYPEER"|"CURLOPT_SSL_VERIFYHOST")){add(Role::Tls,Some(2),None)}else{unknown_calls+=1;true}},
   "hashlib.new"=>add(Role::Algorithm,Some(0),Some("name")),
   "AES.new"=>add(Role::Key,Some(0),Some("key"))&&add(Role::Algorithm,Some(1),Some("mode"))&&add(Role::Nonce,None,Some("nonce"))&&add(Role::Nonce,None,Some("iv")),
   "AESGCM"=>add(Role::Key,Some(0),Some("key")),
   "requests.get"|"requests.post"=>add(Role::Tls,None,Some("verify")),
   "hashlib.md5"|"hashlib.sha256"=>push(&mut facts,api,Role::Algorithm,&nodes[fun],call,true),
   _=>push(&mut facts,api,Role::Entropy,&nodes[fun],call,true),
  };
  if !ok{return Ok(Lowered{status:Status::ResourceLimit,facts:vec![],unknown_calls:0})}
 }
 check(deadline,cancel)?;
 facts.sort_by_key(|f|(f.call_span.start_byte,f.span.start_byte,f.span.end_byte));Ok(Lowered{status:Status::Parsed,facts,unknown_calls})
}
