// SPDX-License-Identifier: Apache-2.0
//! Conservative Python syntax subset; no interpreter, import resolution or evaluation.
pub use crate::frontend::{Failure,Status,Span,Diagnostic,AstNode,Parsed,MAX_SOURCE,MAX_NODES,MAX_DEPTH};
use std::{sync::atomic::AtomicBool,time::Instant};
use tree_sitter::Node;
fn allowed(n:Node<'_>)->bool{
 if !n.is_named(){return true}
 if n.kind()=="block"&&n.named_child_count()==0{return false}
 if n.kind()=="string"{
  let mut c=n.walk();return n.named_children(&mut c).all(|x|matches!(x.kind(),"string_start"|"string_content"|"string_end"|"escape_sequence"));
 }
 matches!(n.kind(),"module"|"comment"|"import_statement"|"import_from_statement"|"dotted_name"|"aliased_import"|"function_definition"|"parameters"|"default_parameter"|"typed_parameter"|"typed_default_parameter"|"type"|"block"|"return_statement"|"expression_statement"|"assignment"|"augmented_assignment"|"identifier"|"attribute"|"call"|"argument_list"|"keyword_argument"|"integer"|"float"|"true"|"false"|"none"|"string_content"|"string_start"|"string_end"|"escape_sequence"|"binary_operator"|"boolean_operator"|"comparison_operator"|"unary_operator"|"not_operator"|"parenthesized_expression"|"for_statement"|"while_statement"|"if_statement"|"elif_clause"|"else_clause"|"pass_statement"|"break_statement"|"continue_statement"|"list"|"tuple"|"dictionary"|"pair"|"subscript"|"slice"|"expression_list"|"generator_expression"|"for_in_clause"|"if_clause"|"list_comprehension")
}
pub fn parse(source:&[u8],deadline:Instant,cancel:&AtomicBool)->Result<Parsed,Failure>{
 crate::frontend::parse(source,deadline,cancel,tree_sitter_python::LANGUAGE.into(),allowed,None)
}
