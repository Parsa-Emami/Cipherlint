// SPDX-License-Identifier: Apache-2.0
//! Conservative PHP syntax subset.
pub use crate::frontend::{Failure,Status,Span,Diagnostic,AstNode,Parsed,MAX_SOURCE,MAX_NODES,MAX_DEPTH};
use std::{sync::atomic::AtomicBool,time::Instant};
use tree_sitter::Node;
fn allowed(n:Node<'_>)->bool{
 if !n.is_named(){return true}
 if n.kind()=="encapsed_string"{let mut c=n.walk();return n.named_children(&mut c).all(|child|matches!(child.kind(),"string_content"|"escape_sequence"));}
 let supported=matches!(n.kind(),
 "program"|"php_tag"|"php_end_tag"|"comment"|"function_definition"|"formal_parameters"|"simple_parameter"|"primitive_type"|"named_type"|"optional_type"|"compound_statement"|"return_statement"|"expression_statement"|"empty_statement"|"assignment_expression"|"augmented_assignment_expression"|"variable_name"|"name"|"qualified_name"|"namespace_name"|"function_call_expression"|"arguments"|"argument"|"integer"|"float"|"boolean"|"null"|"string"|"string_content"|"escape_sequence"|"binary_expression"|"unary_op_expression"|"update_expression"|"parenthesized_expression"|"for_statement"|"while_statement"|"if_statement"|"else_clause"|"else_if_clause"|"break_statement"|"continue_statement"|"array_creation_expression"|"array_element_initializer"|"subscript_expression");
 // Dynamic calls are intentionally outside the initial static syntax subset.
 supported&&(n.kind()!="function_call_expression"||n.child_by_field_name("function").is_some_and(|f|matches!(f.kind(),"name"|"qualified_name")))
}
pub fn parse(source:&[u8],deadline:Instant,cancel:&AtomicBool)->Result<Parsed,Failure>{crate::frontend::parse(source,deadline,cancel,tree_sitter_php::LANGUAGE_PHP.into(),allowed,Some("php_tag"))}
