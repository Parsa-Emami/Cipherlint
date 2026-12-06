// SPDX-License-Identifier: Apache-2.0
//! Shared bounded syntax frontend; never executes or resolves source.
use serde::Serialize;
use std::{sync::atomic::{AtomicBool,Ordering},time::Instant};
use tree_sitter::{Node,Parser,ParseOptions,ParseState,Point};
pub const MAX_SOURCE:usize=2_097_152;
pub const MAX_NODES:usize=50_000;
pub const MAX_DEPTH:usize=256;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Failure{Provider,Cancelled,Deadline}
impl Failure{pub fn code(self)->&'static str{match self{Self::Provider=>"provider_unavailable",Self::Cancelled=>"cancelled",Self::Deadline=>"deadline_exceeded"}}}
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize)]
#[serde(rename_all="snake_case")]
pub enum Status{Parsed,SyntaxError,UnsupportedSyntax,InvalidEncoding,ResourceLimit}
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize)]
pub struct Span{pub start_byte:usize,pub end_byte:usize,pub start_line:usize,pub start_column:usize,pub end_line:usize,pub end_column:usize}
impl Span{fn node(n:Node<'_>)->Self{let a=n.start_position();let b=n.end_position();Self{start_byte:n.start_byte(),end_byte:n.end_byte(),start_line:a.row+1,start_column:a.column+1,end_line:b.row+1,end_column:b.column+1}}}
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Diagnostic{pub code:Status,pub span:Span}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct AstNode{pub kind:&'static str,pub parent:Option<usize>,pub field:Option<&'static str>,pub span:Span,pub named:bool}
#[derive(Debug,PartialEq,Eq)]
pub struct Parsed{pub status:Status,pub nodes:Vec<AstNode>,pub syntax_errors:usize,pub unsupported_nodes:usize,pub diagnostics:Vec<Diagnostic>}
fn check(deadline:Instant,cancel:&AtomicBool)->Result<(),Failure>{if cancel.load(Ordering::Acquire){Err(Failure::Cancelled)}else if Instant::now()>=deadline{Err(Failure::Deadline)}else{Ok(())}}
fn single(status:Status,span:Span)->Parsed{Parsed{status,nodes:vec![],syntax_errors:0,unsupported_nodes:0,diagnostics:vec![Diagnostic{code:status,span}]}}
fn at_start()->Span{Span{start_byte:0,end_byte:0,start_line:1,start_column:1,end_line:1,end_column:1}}
/// Flat, preorder, token-inclusive AST. Parent indices refer to earlier nodes.
/// No lexemes or source text are returned; source byte spans are half-open,
/// lines/columns 1-based, columns measured in UTF-8 bytes.
pub(crate) fn parse(source:&[u8],deadline:Instant,cancel:&AtomicBool,language:tree_sitter::Language,allowed:impl Fn(Node<'_>)->bool,required_tag:Option<&str>)->Result<Parsed,Failure>{
 check(deadline,cancel)?;
 if source.len()>MAX_SOURCE{return Ok(single(Status::ResourceLimit,at_start()))}
 if std::str::from_utf8(source).is_err()||source.contains(&0){return Ok(single(Status::InvalidEncoding,at_start()))}
 let mut parser=Parser::new();
 parser.set_language(&language).map_err(|_|Failure::Provider)?;
 let mut read=|offset:usize,_:Point|source.get(offset..).unwrap_or(&[]);
 let mut progress=|_:&ParseState|check(deadline,cancel).is_err();
 let tree=parser.parse_with_options(&mut read,None,Some(ParseOptions::new().progress_callback(&mut progress)));
 check(deadline,cancel)?;
 let tree=tree.ok_or(Failure::Provider)?;
 let root=tree.root_node();let mut cursor=root.walk();let mut parents=Vec::new();let mut nodes=Vec::new();
 let(mut syntax_errors,mut unsupported_nodes)=(0,0);let(mut syntax,mut unsupported)=(None,None);
 loop{
  check(deadline,cancel)?;
  let n=cursor.node();let span=Span::node(n);
  if nodes.len()>=MAX_NODES||parents.len()>=MAX_DEPTH{return Ok(single(Status::ResourceLimit,span))}
  if n.is_error()||n.is_missing(){syntax_errors+=1;syntax.get_or_insert(span);}
  else if !allowed(n){unsupported_nodes+=1;unsupported.get_or_insert(span);}
  let idx=nodes.len();nodes.push(AstNode{kind:n.kind(),parent:parents.last().copied(),field:cursor.field_name(),span,named:n.is_named()});
  if cursor.goto_first_child(){parents.push(idx);continue}
  loop{
   if cursor.goto_next_sibling(){break}
   if !cursor.goto_parent(){break}
   parents.pop();
  }
  if parents.is_empty()&&cursor.node()==root{break}
 }
 // A syntax failure must never be hidden by a recovered tree or unsupported construct.
 if root.has_error()&&syntax_errors==0{syntax_errors=1;syntax=Some(Span::node(root));}
 let (status,diagnostics)=if let Some(span)=syntax{(Status::SyntaxError,vec![Diagnostic{code:Status::SyntaxError,span}])}
 else if let Some(span)=unsupported{(Status::UnsupportedSyntax,vec![Diagnostic{code:Status::UnsupportedSyntax,span}])}
 else if required_tag.is_some_and(|tag|!nodes.iter().any(|n|n.kind==tag)){unsupported_nodes+=1;(Status::UnsupportedSyntax,vec![Diagnostic{code:Status::UnsupportedSyntax,span:Span::node(root)}])}
 else{(Status::Parsed,vec![])};
 check(deadline,cancel)?;
 Ok(Parsed{status,nodes,syntax_errors,unsupported_nodes,diagnostics})
}
