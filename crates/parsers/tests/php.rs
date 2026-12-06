// SPDX-License-Identifier: Apache-2.0
use cipherlint_parsers::php::{parse,Status,Failure,MAX_SOURCE,MAX_NODES};
use std::{sync::atomic::AtomicBool,time::{Duration,Instant}};
fn read(s:&[u8])->cipherlint_parsers::php::Parsed{parse(s,Instant::now()+Duration::from_secs(5),&AtomicBool::new(false)).unwrap()}
const SAFE:&[u8]=include_bytes!("../../../tests/fixtures/cipherlint/C09/safe.php");
const UNSAFE:&[u8]=include_bytes!("../../../tests/fixtures/cipherlint/C09/unsafe.php");
#[test]fn actual_php_reference_pair_parses(){
 for s in [SAFE,UNSAFE]{let a=read(s);assert_eq!(a.status,Status::Parsed,"{:?}",a.diagnostics);assert_eq!(a.syntax_errors,0);assert_eq!(a.unsupported_nodes,0);assert!(a.nodes.iter().any(|n|n.kind=="function_definition"));assert!(a.nodes.iter().any(|n|n.kind=="function_call_expression"));assert_eq!(a,read(s));}
}
#[test]fn ast_spans_and_parent_indices_are_exact(){
 let s=b"<?php\nfunction demo() { return 42; }\n";let a=read(s);assert_eq!(a.status,Status::Parsed);let root=&a.nodes[0];assert_eq!(root.parent,None);assert_eq!(root.kind,"program");assert_eq!(root.span.start_byte,0);assert_eq!(root.span.end_byte,s.len());
 let lit=a.nodes.iter().find(|n|n.kind=="integer").unwrap();assert_eq!(&s[lit.span.start_byte..lit.span.end_byte],b"42");assert_eq!(lit.span.start_line,2);assert_eq!(lit.span.start_column,26);assert_eq!(lit.span.end_column,28);
 for (i,n) in a.nodes.iter().enumerate().skip(1){let p=n.parent.unwrap();assert!(p<i);assert!(a.nodes[p].span.start_byte<=n.span.start_byte&&a.nodes[p].span.end_byte>=n.span.end_byte);}
}
#[test]fn malformed_and_unsupported_have_explicit_coverage(){
 for(s,status)in [(include_bytes!("../../../tests/fixtures/cipherlint/C09/invalid.php").as_slice(),Status::SyntaxError),(include_bytes!("../../../tests/fixtures/cipherlint/C09/unsupported.php").as_slice(),Status::UnsupportedSyntax),(b"<?php $f();".as_slice(),Status::UnsupportedSyntax),(b"not php".as_slice(),Status::UnsupportedSyntax),(b"".as_slice(),Status::UnsupportedSyntax)]{let a=read(s);assert_eq!(a.status,status);assert_eq!(a.diagnostics.len(),1);assert_eq!(a.diagnostics[0].code,status);assert!(a.diagnostics[0].span.end_byte<=s.len());}
}
#[test]fn byte_columns_and_invalid_encoding(){
 let s="<?php\n// \u{e9}\nreturn 1;".as_bytes();let a=read(s);assert_eq!(a.status,Status::Parsed);let comment=a.nodes.iter().find(|n|n.kind=="comment").unwrap();assert_eq!(comment.span.end_column,6);
 for s in [b"<?php \xff".as_slice(),b"<?php \0".as_slice()]{assert_eq!(read(s).status,Status::InvalidEncoding);}
}
#[test]fn resource_depth_node_and_source_limits(){
 assert_eq!(read(&vec![b' ';MAX_SOURCE+1]).status,Status::ResourceLimit);
 let deep=format!("<?php $x={}1{};","(".repeat(300),")".repeat(300));assert_eq!(read(deep.as_bytes()).status,Status::ResourceLimit);
 let many=format!("<?php\n{}","$x=1;\n".repeat(MAX_NODES/2));assert_eq!(read(many.as_bytes()).status,Status::ResourceLimit);
}
#[test]fn parser_cancellation_and_deadline(){
 assert_eq!(parse(SAFE,Instant::now()+Duration::from_secs(1),&AtomicBool::new(true)),Err(Failure::Cancelled));
 assert_eq!(parse(SAFE,Instant::now(),&AtomicBool::new(false)),Err(Failure::Deadline));
 assert_eq!(read(SAFE).status,Status::Parsed);
}

#[test]fn static_double_quoted_strings_supported_interpolation_not(){
 let static_string=read(br#"<?php file_put_contents("/tmp/synthetic-path", "unsafe");"#);
 assert_eq!(static_string.status,Status::Parsed,"{:?}",static_string.diagnostics);
 for source in [br#"<?php $s="hello $name";"#.as_slice(),br#"<?php $s="{$obj->field}";"#.as_slice()]{
  let r=read(source);assert_eq!(r.status,Status::UnsupportedSyntax);assert!(r.unsupported_nodes>0);
 }
}
