// SPDX-License-Identifier: Apache-2.0
//! Conservative PHP syntax frontend; never executes or resolves source.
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
pub struct AstNode{pub kind:&'static str,pub parent:Option<usize>,pub span:Span,pub named:bool}
#[derive(Debug,PartialEq,Eq)]
pub struct Parsed{pub status:Status,pub nodes:Vec<AstNode>,pub syntax_errors:usize,pub unsupported_nodes:usize,pub diagnostics:Vec<Diagnostic>}
fn check(deadline:Instant,cancel:&AtomicBool)->Result<(),Failure>{if cancel.load(Ordering::Acquire){Err(Failure::Cancelled)}else if Instant::now()>=deadline{Err(Failure::Deadline)}else{Ok(())}}
fn single(status:Status,span:Span)->Parsed{Parsed{status,nodes:vec![],syntax_errors:0,unsupported_nodes:0,diagnostics:vec![Diagnostic{code:status,span}]}}
fn at_start()->Span{Span{start_byte:0,end_byte:0,start_line:1,start_column:1,end_line:1,end_column:1}}
fn allowed(n:Node<'_>)->bool{
 if !n.is_named(){return true}
 if n.kind()=="encapsed_string"{let mut c=n.walk();return n.named_children(&mut c).all(|child|matches!(child.kind(),"string_content"|"escape_sequence"));}
 let supported=matches!(n.kind(),
 "program"|"php_tag"|"php_end_tag"|"comment"|"function_definition"|"formal_parameters"|"simple_parameter"|"primitive_type"|"named_type"|"optional_type"|"compound_statement"|"return_statement"|"expression_statement"|"empty_statement"|"assignment_expression"|"augmented_assignment_expression"|"variable_name"|"name"|"qualified_name"|"namespace_name"|"function_call_expression"|"arguments"|"argument"|"integer"|"float"|"boolean"|"null"|"string"|"string_content"|"escape_sequence"|"binary_expression"|"unary_op_expression"|"update_expression"|"parenthesized_expression"|"for_statement"|"while_statement"|"if_statement"|"else_clause"|"else_if_clause"|"break_statement"|"continue_statement"|"array_creation_expression"|"array_element_initializer"|"subscript_expression");
 // Dynamic calls are intentionally outside the initial static syntax subset.
 supported&&(n.kind()!="function_call_expression"||n.child_by_field_name("function").is_some_and(|f|matches!(f.kind(),"name"|"qualified_name")))
}
/// Flat, preorder, token-inclusive AST. Parent indices refer to earlier nodes.
/// No lexemes or source text are returned; source byte spans are half-open,
/// lines/columns 1-based, columns measured in UTF-8 bytes.
pub fn parse(source:&[u8],deadline:Instant,cancel:&AtomicBool)->Result<Parsed,Failure>{
 check(deadline,cancel)?;
 if source.len()>MAX_SOURCE{return Ok(single(Status::ResourceLimit,at_start()))}
 if std::str::from_utf8(source).is_err()||source.contains(&0){return Ok(single(Status::InvalidEncoding,at_start()))}
 let mut parser=Parser::new();
 parser.set_language(&tree_sitter_php::LANGUAGE_PHP.into()).map_err(|_|Failure::Provider)?;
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
  let idx=nodes.len();nodes.push(AstNode{kind:n.kind(),parent:parents.last().copied(),span,named:n.is_named()});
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
 else if !nodes.iter().any(|n|n.kind=="php_tag"){unsupported_nodes+=1;(Status::UnsupportedSyntax,vec![Diagnostic{code:Status::UnsupportedSyntax,span:Span::node(root)}])}
 else{(Status::Parsed,vec![])};
 check(deadline,cancel)?;
 Ok(Parsed{status,nodes,syntax_errors,unsupported_nodes,diagnostics})
}
