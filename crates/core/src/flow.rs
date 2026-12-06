// SPDX-License-Identifier: Apache-2.0
//! C12: bounded, conservative straight-line intraprocedural provenance.
//! No interpreter, callee identity proof, literal bytes or cross-scope propagation.
use crate::{files::{Language,SourceFile},ir::{self,Fact,Role,ValueKind}};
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
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum EntropyQuality{Weak,Secure}
pub fn entropy_quality(api:&str)->Option<EntropyQuality>{
 match api{"rand"|"mt_rand"|"random.getrandbits"|"random.randint"|"random.randbytes"=>Some(EntropyQuality::Weak),"random_bytes"|"random_int"|"secrets.token_bytes"|"os.urandom"=>Some(EntropyQuality::Secure),_=>None}
}
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Origin{pub kind:OriginKind,pub spans:Vec<Span>,pub hops:u8,pub summary:Summary,#[serde(skip)] pub entropy_api:Option<&'static str>}
impl Origin{
 fn unknown()->Self{Self{kind:OriginKind::Unknown,spans:vec![],hops:0,summary:Summary::None,entropy_api:None}}
 fn at(kind:OriginKind,span:Span,summary:Summary)->Self{Self{kind,spans:vec![span],hops:0,summary,entropy_api:None}}
 fn through(mut self)->Self{if self.kind==OriginKind::Unknown||self.hops>=MAX_HOPS{return Self::unknown()}self.hops+=1;self}
}
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct FlowFact{pub fact:Fact,pub origin:Origin}
#[derive(Debug,PartialEq,Eq,Serialize)]
pub struct FlowResult{pub status:Status,pub facts:Vec<FlowFact>,pub unknown_calls:usize,#[serde(skip)] pub unresolved_aead:usize,#[serde(skip)] pub aead:Vec<AeadUse>}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct AeadUse{pub nonce:FlowFact,pub key:Origin,pub family:&'static str,pub reuse_of:Option<usize>}
pub fn literal_bytes(source:&SourceFile,o:&Origin)->bool{
 if o.kind!=OriginKind::Literal{return false}
 let Some(s)=o.spans.first().and_then(|s|source.bytes.get(s.start_byte..s.end_byte))else{return false};
 let s=if source.language==Language::Python&&matches!(s.first(),Some(b'b'|b'B')){&s[1..]}else{s};
 s.len()>=2&&matches!(s[0],b'\''|b'"')&&s.last()==Some(&s[0])
}
type Env<'a>=BTreeMap<&'a str,Origin>;
struct Analysis<'a>{
 source:&'a SourceFile,nodes:&'a [AstNode],children:Vec<Vec<usize>>,
 shadowed:BTreeSet<&'a str>,imports:BTreeMap<&'a str,usize>,key_mode:bool,deadline:Instant,cancel:&'a AtomicBool,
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
  if self.key_mode&&self.source.language==Language::Python&&(matches!(s,"AESGCM"|"AES.new")||matches!(root,"random"|"secrets"|"os"|"hashlib"))&&!self.imports.get(root).is_some_and(|&end|end<=self.nodes[i].span.start_byte){return None}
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
   (Language::Php,"random_bytes"|"random_int"|"rand"|"mt_rand")|(Language::Python,"random.getrandbits"|"random.randint"|"random.randbytes"|"secrets.token_bytes"|"os.urandom")=>Summary::Entropy,
   (Language::Php,"hash"|"hash_hmac")|(Language::Python,"hashlib.new"|"hashlib.md5"|"hashlib.sha256")=>Summary::Hash,
   (Language::Php,"openssl_encrypt"|"openssl_decrypt")|(Language::Python,"AES.new"|"AESGCM")=>Summary::Cipher,
   _=>Summary::None
  }
 }
 fn entropy_api(&self,i:usize)->Option<&'static str>{
  if self.summary(i)!=Summary::Entropy{return None}
  let api=match self.call_name(i)?.as_str(){
   "rand"=>"rand","mt_rand"=>"mt_rand","random_bytes"=>"random_bytes","random_int"=>"random_int",
   "random.getrandbits"=>"random.getrandbits","random.randint"=>"random.randint","random.randbytes"=>"random.randbytes","secrets.token_bytes"=>"secrets.token_bytes","os.urandom"=>"os.urandom",_=>return None
  };
  if self.source.language==Language::Python{
   let module=api.split('.').next()?;
   // Only a preceding direct module import supplies syntactic module evidence.
   if !self.imports.get(module).is_some_and(|&end|end<=self.nodes[i].span.start_byte){return None}
  }
  Some(api)
 }
 fn call_origin(&self,i:usize,s:Summary)->Origin{
  let mut o=Origin::at(if s==Summary::Entropy{OriginKind::EntropyCandidate}else{OriginKind::CallCandidate},self.nodes[i].span,s);
  if s==Summary::Entropy{o.entropy_api=self.entropy_api(i)}o
 }
 fn unwrap_arg(&self,j:usize)->Option<usize>{
  match self.nodes[j].kind{"argument"=>self.one(j),"keyword_argument"=>self.field(j,"value"),_=>Some(j)}
 }
 fn call_args(&self,i:usize)->Option<Vec<usize>>{
  let args=self.field(i,"arguments")?;
  if !matches!(self.nodes[args].kind,"arguments"|"argument_list"){return None}
  self.named(args).map(|j|self.unwrap_arg(j)).collect()
 }
 fn direct_entropy_arg(&self,i:usize)->bool{
  self.key_mode&&self.call_args(i).is_some_and(|args|args.iter().filter(|&&j|self.entropy_api(j).is_some()).count()==1&&args.iter().all(|&j|self.simple_arg(j)||self.entropy_api(j).is_some()))
 }
 fn value(&self,i:usize,env:&Env<'a>)->Origin{
  let n=&self.nodes[i];if literal(n.kind){return Origin::at(OriginKind::Literal,n.span,Summary::None)}
  if variable(n.kind){return env.get(self.lex(i)).cloned().unwrap_or_else(Origin::unknown)}
  let s=self.summary(i);
  if s!=Summary::None{return self.call_origin(i,s)}
  Origin::unknown()
 }
 fn mark(&self,i:usize,facts:&mut [FlowFact],env:&Env<'a>){
  if (!self.simple_call(i)&&!self.direct_entropy_arg(i))||self.call_name(i).is_none(){return}
  let call=self.nodes[i].span;
  let start=facts.partition_point(|f|f.fact.call_span.start_byte<call.start_byte);
  for item in facts[start..].iter_mut().take_while(|f|f.fact.call_span.start_byte==call.start_byte){
   if item.fact.call_span!=call{continue}
   let f=&item.fact;
   item.origin=match f.value_kind{
    ValueKind::Literal=>Origin::at(OriginKind::Literal,f.span,Summary::None),
    ValueKind::Reference=>{let s=std::str::from_utf8(&self.source.bytes[f.span.start_byte..f.span.end_byte]).unwrap_or("");env.get(s).cloned().unwrap_or_else(Origin::unknown)},
    ValueKind::Api=>{let s=self.summary(i);if s==Summary::Entropy{self.call_origin(i,s)}else{Origin::at(OriginKind::Api,f.span,s)}},
    ValueKind::Call if self.key_mode=>self.call_args(i).and_then(|args|args.into_iter().find(|&j|self.nodes[j].span==f.span&&self.entropy_api(j).is_some())).map(|j|self.call_origin(j,Summary::Entropy)).unwrap_or_else(Origin::unknown),
    _=>Origin::unknown()
   };
  }
 }

 // Strict structural recognition for named, zero-argument key byte factories.
 // Function name alone is insufficient: require a supported return data path.
 fn int(&self,i:usize,n:usize)->bool{self.nodes[i].kind=="integer"&&self.lex(i).parse::<usize>()==Ok(n)}
 fn count(&self,i:usize)->bool{self.nodes[i].kind=="integer"&&self.lex(i).parse::<usize>().is_ok_and(|n|(1..=4096).contains(&n))}
 fn named_call(&self,i:usize,name:&str)->Option<Vec<usize>>{
  if self.call_name(i)?.as_str()!=name{return None}self.call_args(i)
 }
 fn py_generator(&self,ret:usize)->Option<usize>{
  if self.call_name(ret)?.as_str()!="bytes"{return None}
  let generator_node=self.field(ret,"arguments")?;
  if self.nodes[generator_node].kind!="generator_expression"{return None}
  let children:Vec<_>=self.named(generator_node).collect();if children.len()!=2{return None}
  let rng=self.field(generator_node,"body")?;let clause=children[1];
  if children[0]!=rng||self.nodes[clause].kind!="for_in_clause"{return None}
  let var=self.field(clause,"left")?;if self.nodes[var].kind!="identifier"||matches!(self.lex(var),"random"|"bytes"|"range"){return None}
  let range=self.named_call(self.field(clause,"right")?,"range")?;
  if range.len()!=1||!self.count(range[0]){return None}
  let a=self.named_call(rng,"random.getrandbits")?;
  if a.len()!=1||!self.int(a[0],8)||self.entropy_api(rng)!=Some("random.getrandbits"){return None}Some(rng)
 }
 fn php_generator(&self,body:&[usize],ret:usize)->Option<usize>{
  if body.len()!=3||self.nodes[body[0]].kind!="expression_statement"||self.nodes[body[1]].kind!="for_statement"||self.nodes[ret].kind!="variable_name"{return None}
  let init=self.one(body[0])?;if self.nodes[init].kind!="assignment_expression"{return None}
  let key=self.field(init,"left")?;let empty=self.field(init,"right")?;
  if self.nodes[key].kind!="variable_name"||self.lex(key)!=self.lex(ret)||!matches!(self.lex(empty),"''"|"\"\""){return None}
  let loop_i=body[1];let init=self.field(loop_i,"initialize")?;let cond=self.field(loop_i,"condition")?;let upd=self.field(loop_i,"update")?;
  if self.nodes[init].kind!="assignment_expression"||self.nodes[cond].kind!="binary_expression"||self.nodes[upd].kind!="update_expression"{return None}
  let counter=self.field(init,"left")?;if self.nodes[counter].kind!="variable_name"||self.lex(counter)==self.lex(key)||!self.int(self.field(init,"right")?,0){return None}
  if self.lex(self.field(cond,"left")?)!=self.lex(counter)||self.lex(self.field(cond,"operator")?)!="<"||!self.count(self.field(cond,"right")?){return None}
  if self.lex(self.field(upd,"argument")?)!=self.lex(counter)||self.lex(self.field(upd,"operator")?)!="++"{return None}
  let block=self.field(loop_i,"body")?;if self.nodes[block].kind!="compound_statement"{return None}
  let stmt=self.one(block)?;if self.nodes[stmt].kind!="expression_statement"{return None}
  let append=self.one(stmt)?;if self.nodes[append].kind!="augmented_assignment_expression"||self.lex(self.field(append,"left")?)!=self.lex(key)||self.lex(self.field(append,"operator")?)!=".="{return None}
  let chr=self.named_call(self.field(append,"right")?,"chr")?;if chr.len()!=1{return None}let rng=chr[0];
  if !matches!(self.entropy_api(rng),Some("mt_rand"|"rand")){return None}
  let args=self.call_args(rng)?;if args.len()!=2||!self.int(args[0],0)||!self.int(args[1],255){return None}Some(rng)
 }
 fn generator(&self,i:usize)->Option<FlowFact>{
  if self.nodes[i].kind!="function_definition"{return None}
  let name=self.lex(self.field(i,"name")?);
  if !matches!(name,"key_bytes"|"generate_key"|"generate_key_bytes"){return None}
  if self.named(self.field(i,"parameters")?).next().is_some(){return None}
  let body:Vec<_>=self.named(self.field(i,"body")?).collect();
  let last=*body.last()?;if self.nodes[last].kind!="return_statement"{return None}let ret=self.one(last)?;
  let rng=if body.len()==1&&self.entropy_api(ret).is_some(){Some(ret)}else if self.source.language==Language::Python&&body.len()==1{self.py_generator(ret)}else if self.source.language==Language::Php{self.php_generator(&body,ret)}else{None};
  let origin=rng.map(|j|self.call_origin(j,Summary::Entropy)).unwrap_or_else(Origin::unknown);
  Some(FlowFact{fact:Fact{api:"key-generator-return",role:Role::Key,value_kind:ValueKind::Expression,span:self.nodes[ret].span,call_span:self.nodes[i].span},origin})
 }


 fn known_material(&self,o:Origin)->Origin{
  if literal_bytes(self.source,&o)||o.kind==OriginKind::EntropyCandidate&&o.entropy_api.is_some(){o}else{Origin::unknown()}
 }
 fn same_material(&self,a:&Origin,b:&Origin)->bool{
  if literal_bytes(self.source,a)&&literal_bytes(self.source,b){
   let x=a.spans[0];let y=b.spans[0];
   return x.end_byte-x.start_byte<=4096&&y.end_byte-y.start_byte<=4096&&self.source.bytes[x.start_byte..x.end_byte]==self.source.bytes[y.start_byte..y.end_byte]
  }
  a.kind==OriginKind::EntropyCandidate&&b.kind==OriginKind::EntropyCandidate&&a.entropy_api.is_some()&&a.entropy_api==b.entropy_api&&a.hops>0&&b.hops>0&&a.spans==b.spans
 }
 // Resolve only simple positional/keyword shapes, reject duplicate and mixed ambiguous bindings.
 fn exact_args(&self,i:usize)->Option<(Vec<usize>,BTreeMap<&'a str,usize>)>{
  let args=self.field(i,"arguments")?;
  if !matches!(self.nodes[args].kind,"arguments"|"argument_list"){return None}
  let mut positional=Vec::new();let mut keywords=BTreeMap::new();
  for j in self.named(args){
   if self.nodes[j].kind=="keyword_argument"{
    let name=self.lex(self.field(j,"name")?);let val=self.field(j,"value")?;
    if keywords.insert(name,val).is_some(){return None}
   }else{
    if !keywords.is_empty(){return None}
    let v=self.unwrap_arg(j)?;if !self.simple_arg(v)&&self.entropy_api(v).is_none(){return None}positional.push(v);
   }
  }
  if keywords.values().any(|&j|!self.simple_arg(j)&&self.entropy_api(j).is_none()){return None}
  Some((positional,keywords))
 }
 fn arg(pos:&[usize],kw:&BTreeMap<&str,usize>,i:usize,name:&str)->Option<usize>{
  match(pos.get(i).copied(),kw.get(name).copied()){(Some(_),Some(_))=>None,(a,b)=>a.or(b)}
 }
 fn aead_call(&self,i:usize,env:&Env<'a>,objects:&BTreeMap<&'a str,Origin>)->Option<AeadUse>{
  let (pos,kw)=self.exact_args(i)?;
  let name=self.call_name(i);
  let (api,family,key,nonce)=match (self.source.language,name.as_deref()){
   (Language::Php,Some("openssl_encrypt"))=>{
    if !kw.is_empty()||pos.len()<6||pos.len()>8||self.nodes[pos[5]].kind!="variable_name"{return None}
    let algo=self.value(pos[1],env);if !literal_bytes(self.source,&algo){return None}
    let s=algo.spans[0];let text=std::str::from_utf8(&self.source.bytes[s.start_byte..s.end_byte]).ok()?;
    let family=match text.trim_matches(|c|c=='\''||c=='"').to_ascii_lowercase().as_str(){"aes-128-gcm"=>"aes-128-gcm","aes-192-gcm"=>"aes-192-gcm","aes-256-gcm"=>"aes-256-gcm","aes-128-ccm"=>"aes-128-ccm","aes-192-ccm"=>"aes-192-ccm","aes-256-ccm"=>"aes-256-ccm",_=>return None};
    ("openssl_encrypt",family,self.value(pos[2],env),pos[4])
   }
   (Language::Python,Some("AES.new"))=>{
    if pos.len()>2||kw.keys().any(|k|!matches!(*k,"key"|"mode"|"nonce"|"mac_len")){return None}
    let mode=Self::arg(&pos,&kw,1,"mode")?;
    let family=match self.lex(mode){"AES.MODE_GCM"=>"aes-gcm-init","AES.MODE_CCM"=>"aes-ccm-init","AES.MODE_EAX"=>"aes-eax-init",_=>return None};
    ("AES.new",family,self.value(Self::arg(&pos,&kw,0,"key")?,env),*kw.get("nonce")?)
   }
   (Language::Python,_)=>{
    let fun=self.field(i,"function")?;
    if self.nodes[fun].kind!="attribute"{return None}
    let receiver=self.field(fun,"object")?;let method=self.field(fun,"attribute")?;
    if self.nodes[receiver].kind!="identifier"||self.lex(method)!="encrypt"||pos.len()>3||kw.keys().any(|k|!matches!(*k,"nonce"|"data"|"associated_data")){return None}
    let key=objects.get(self.lex(receiver))?.clone();
    Self::arg(&pos,&kw,1,"data")?;Self::arg(&pos,&kw,2,"associated_data")?;
    ("AESGCM.encrypt","aes-gcm",key,Self::arg(&pos,&kw,0,"nonce")?)
   }
   _=>return None
  };
  let origin=self.known_material(self.value(nonce,env));
  let n=&self.nodes[nonce];let value_kind=if literal(n.kind){ValueKind::Literal}else if variable(n.kind){ValueKind::Reference}else if is_call(n.kind){ValueKind::Call}else{ValueKind::Expression};
  Some(AeadUse{nonce:FlowFact{fact:Fact{api,role:Role::Nonce,value_kind,span:n.span,call_span:self.nodes[i].span},origin},key:self.known_material(key),family,reuse_of:None})
 }
 fn invalidate_tag(&self,i:usize,env:&mut Env<'a>)->bool{
  if self.source.language!=Language::Php||self.call_name(i).as_deref()!=Some("openssl_encrypt"){return true}
  let Some(args)=self.call_args(i)else{env.clear();return false};
  if let Some(&tag)=args.get(5){
   if self.nodes[tag].kind=="variable_name"{env.remove(self.lex(tag));}else{env.clear();return false}
  }
  true
 }
 fn unresolved_aead_call(&self,i:usize,env:&Env<'a>)->bool{
  match (self.source.language,self.call_name(i).as_deref()){
   (Language::Php,Some("openssl_encrypt"))=>{
    let Some((pos,_))=self.exact_args(i)else{return true};let Some(&alg)=pos.get(1)else{return true};
    let o=self.value(alg,env);if !literal_bytes(self.source,&o){return true}
    let s=o.spans[0];let Ok(text)=std::str::from_utf8(&self.source.bytes[s.start_byte..s.end_byte])else{return true};
    let alg=text.trim_matches(|c|c=='\''||c=='"').to_ascii_lowercase();
    // Explicit known non-AEAD algorithms are not nonce-uniqueness claims.
    !matches!(alg.as_str(),"aes-128-cbc"|"aes-192-cbc"|"aes-256-cbc"|"aes-128-ctr"|"aes-192-ctr"|"aes-256-ctr"|"aes-128-ecb"|"aes-192-ecb"|"aes-256-ecb")
   }
   (Language::Python,Some("AES.new"))=>{
    let Some((pos,kw))=self.exact_args(i)else{return true};
    let Some(mode)=Self::arg(&pos,&kw,1,"mode")else{return true};
    match self.lex(mode){"AES.MODE_CBC"|"AES.MODE_ECB"|"AES.MODE_CTR"|"AES.MODE_CFB"|"AES.MODE_OFB"=>false,"AES.MODE_GCM"|"AES.MODE_CCM"|"AES.MODE_EAX"=>kw.contains_key("nonce"),_=>true}
   }
   _=>false
  }
 }
 fn aead_body(&self,body:usize,out:&mut Vec<AeadUse>,unresolved:&mut usize)->Result<bool,Failure>{
  let mut env=Env::new();let mut objects:BTreeMap<&str,Origin>=BTreeMap::new();let mut prior:Vec<usize>=Vec::new();
  for i in self.named(body){check(self.deadline,self.cancel)?;
   let k=self.nodes[i].kind;if matches!(k,"php_tag"|"php_end_tag"|"pass_statement"|"empty_statement"){continue}
   let expr=if matches!(k,"expression_statement"|"return_statement"){self.one(i)}else{None};
   let Some(e)=expr else{env.clear();objects.clear();prior.clear();if k=="return_statement"{break}continue};
   let (left,rhs)=if is_assignment(self.nodes[e].kind){
    let (Some(l),Some(r))=(self.field(e,"left"),self.field(e,"right"))else{env.clear();objects.clear();prior.clear();continue};
    if !variable(self.nodes[l].kind){env.clear();objects.clear();prior.clear();continue}(Some(self.lex(l)),r)
   }else{(None,e)};
   let mut recognized=false;
   if is_call(self.nodes[rhs].kind){
    if let Some(mut use_) = self.aead_call(rhs,&env,&objects){
     if out.len()>=256{return Ok(false)}
     // Only actual encrypt calls, not separate cipher constructors, prove a repeated use candidate.
     if use_.nonce.fact.api!="AES.new"{
      for &p in &prior{check(self.deadline,self.cancel)?;let old=&out[p];if old.family==use_.family&&self.same_material(&old.key,&use_.key)&&self.same_material(&old.nonce.origin,&use_.nonce.origin){use_.reuse_of=Some(p);break}}
      prior.push(out.len());
     }
     out.push(use_);recognized=true;
    }else if self.unresolved_aead_call(rhs,&env){*unresolved+=1;}
   }
   let mut origin=self.value(rhs,&env);
   let object=if self.source.language==Language::Python&&self.call_name(rhs).as_deref()==Some("AESGCM"){
    self.exact_args(rhs).and_then(|(pos,kw)|if pos.len()<=1&&kw.keys().all(|k|*k=="key"){Self::arg(&pos,&kw,0,"key")}else{None}).map(|j|self.known_material(self.value(j,&env)).through())
   }else if variable(self.nodes[rhs].kind){objects.get(self.lex(rhs)).cloned()}else{None};
   if !recognized&&object.is_none()&&self.summary(rhs)==Summary::None&&!literal(self.nodes[rhs].kind)&&!variable(self.nodes[rhs].kind){env.clear();objects.clear();prior.clear();origin=Origin::unknown();}
   if is_call(self.nodes[rhs].kind)&&!self.invalidate_tag(rhs,&mut env){objects.clear();prior.clear();}
   if let Some(left)=left{
    if env.len()>=MAX_BINDINGS&&!env.contains_key(left){return Ok(false)}
    env.insert(left,origin.through());objects.remove(left);
    if let Some(o)=object{objects.insert(left,o);}
   }
   if k=="return_statement"{break}
  }
  Ok(true)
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
    if is_call(self.nodes[right].kind){self.mark(right,facts,&env);if self.summary(right)==Summary::None{env.clear();origin=Origin::unknown();}else{self.invalidate_tag(right,&mut env);}}
    else if !literal(self.nodes[right].kind)&&!variable(self.nodes[right].kind){env.clear();origin=Origin::unknown();}
    if env.len()>=MAX_BINDINGS&&!env.contains_key(self.lex(left)){return Ok(false)}
    env.insert(self.lex(left),origin.through());
   }else if is_call(self.nodes[e].kind){
    self.mark(e,facts,&env);
    if self.summary(e)==Summary::None{env.clear()}else{self.invalidate_tag(e,&mut env);}
   }else{env.clear();}
   if k=="return_statement"{break}
  }
  Ok(true)
 }
}
pub fn analyze(source:&SourceFile,deadline:Instant,cancel:&AtomicBool)->Result<FlowResult,Failure>{analyze_mode(source,deadline,cancel,false,false)}
pub fn analyze_keys(source:&SourceFile,deadline:Instant,cancel:&AtomicBool)->Result<FlowResult,Failure>{analyze_mode(source,deadline,cancel,true,false)}
pub fn analyze_key_nonce(source:&SourceFile,deadline:Instant,cancel:&AtomicBool)->Result<FlowResult,Failure>{analyze_mode(source,deadline,cancel,true,true)}
fn analyze_mode(source:&SourceFile,deadline:Instant,cancel:&AtomicBool,key_mode:bool,nonce_mode:bool)->Result<FlowResult,Failure>{
 let parsed=match source.language{Language::Php=>php::parse(&source.bytes,deadline,cancel),Language::Python=>python::parse(&source.bytes,deadline,cancel)}?;
 let ir=ir::lower_parsed(source,&parsed,deadline,cancel)?;
 if ir.status!=Status::Parsed{return Ok(FlowResult{status:ir.status,facts:vec![],unknown_calls:0,unresolved_aead:0,aead:vec![]})}
 let nodes=&parsed.nodes;let mut children=vec![Vec::new();nodes.len()];
 for(i,n)in nodes.iter().enumerate(){check(deadline,cancel)?;if let Some(p)=n.parent{children[p].push(i);}}
 let mut a=Analysis{source,nodes,children,shadowed:BTreeSet::new(),imports:BTreeMap::new(),key_mode,deadline,cancel};
 // File-wide overapproximation of lexical shadowing; never claim import identity.
 let mut shadowed=BTreeSet::new();let mut imports=BTreeMap::new();let mut trusted_from=BTreeSet::new();
 if source.language==Language::Python{
  for i in a.named(0){check(deadline,cancel)?;
   if nodes[i].kind=="import_statement"{
    for j in a.named(i){if nodes[j].kind=="dotted_name"&&matches!(a.lex(j),"random"|"secrets"|"os"|"hashlib"){imports.entry(a.lex(j)).or_insert(nodes[i].span.end_byte);}}
   }
   if key_mode&&nodes[i].kind=="import_from_statement"{
    if let (Some(module),Some(name))=(a.field(i,"module_name"),a.field(i,"name")){
     let nm=a.lex(name);let recognized=matches!((a.lex(module),nm),("cryptography.hazmat.primitives.ciphers.aead","AESGCM")|("Crypto.Cipher","AES")|("Cryptodome.Cipher","AES"));
     if recognized&&nodes[name].kind=="dotted_name"&&a.named(i).count()==2{imports.entry(nm).or_insert(nodes[i].span.end_byte);trusted_from.insert(i);}
    }
   }
  }
 }
 for(i,n)in nodes.iter().enumerate(){check(deadline,cancel)?;
  if is_assignment(n.kind)||matches!(n.kind,"augmented_assignment"|"augmented_assignment_expression"|"for_statement"|"for_in_clause"){
   if let Some(j)=a.field(i,"left"){let mut todo=vec![j];while let Some(k)=todo.pop(){check(deadline,cancel)?;if variable(nodes[k].kind){shadowed.insert(a.lex(k));}todo.extend(a.children[k].iter().copied());}}
  }
  if n.kind=="function_definition"{if let Some(j)=a.field(i,"name"){shadowed.insert(a.lex(j));}}
  if key_mode&&n.kind=="import_statement"{
   for j in a.named(i){if nodes[j].kind=="dotted_name"{let name=a.lex(j);let root=name.split('.').next().unwrap_or("");if n.parent!=Some(0)||!matches!(name,"random"|"secrets"|"os"|"hashlib"){shadowed.insert(root);}}}
  }
  if matches!(n.kind,"parameters"|"formal_parameters"|"import_from_statement"|"aliased_import")&&!trusted_from.contains(&i){
   let mut todo=vec![i];while let Some(j)=todo.pop(){check(deadline,cancel)?;if variable(nodes[j].kind)||nodes[j].kind=="name"{shadowed.insert(a.lex(j));}todo.extend(a.children[j].iter().copied());}
  }
 }
 a.shadowed=shadowed;a.imports=imports;
 let mut facts:Vec<_>=ir.facts.into_iter().map(|fact|FlowFact{fact,origin:Origin::unknown()}).collect();
 if !a.body(0,&mut facts)?{return Ok(FlowResult{status:Status::ResourceLimit,facts:vec![],unknown_calls:0,unresolved_aead:0,aead:vec![]})}
 for(i,n)in nodes.iter().enumerate(){check(deadline,cancel)?;if n.kind=="function_definition"{if let Some(body)=a.field(i,"body"){if !a.body(body,&mut facts)?{return Ok(FlowResult{status:Status::ResourceLimit,facts:vec![],unknown_calls:0,unresolved_aead:0,aead:vec![]})}}}}
 if key_mode{
  for i in a.named(0){check(deadline,cancel)?;
   if let Some(f)=a.generator(i){if facts.len()>=4096{return Ok(FlowResult{status:Status::ResourceLimit,facts:vec![],unknown_calls:0,unresolved_aead:0,aead:vec![]})}facts.push(f);}
  }
  facts.sort_by_key(|f|(f.fact.call_span.start_byte,f.fact.span.start_byte,f.fact.span.end_byte));
 }
 let mut aead=Vec::new();let mut unresolved_aead=0usize;
 if nonce_mode{
  if !a.aead_body(0,&mut aead,&mut unresolved_aead)?{return Ok(FlowResult{status:Status::ResourceLimit,facts:vec![],unknown_calls:0,unresolved_aead:0,aead:vec![]})}
  for(i,n)in nodes.iter().enumerate(){check(deadline,cancel)?;if n.kind=="function_definition"{if let Some(body)=a.field(i,"body"){if !a.aead_body(body,&mut aead,&mut unresolved_aead)?{return Ok(FlowResult{status:Status::ResourceLimit,facts:vec![],unknown_calls:0,unresolved_aead:0,aead:vec![]})}}}}
 }
 check(deadline,cancel)?;Ok(FlowResult{status:Status::Parsed,facts,unknown_calls:ir.unknown_calls,unresolved_aead,aead})
}
