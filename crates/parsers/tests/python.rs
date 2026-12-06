// SPDX-License-Identifier: Apache-2.0
use cipherlint_parsers::python::{parse,Status,Failure,MAX_SOURCE,MAX_NODES};
use std::{sync::atomic::AtomicBool,time::{Duration,Instant}};
fn read(s:&[u8])->cipherlint_parsers::python::Parsed{parse(s,Instant::now()+Duration::from_secs(5),&AtomicBool::new(false)).unwrap()}
const SAFE:&[u8]=include_bytes!("../../../tests/fixtures/cipherlint/C10/safe.py");
const UNSAFE:&[u8]=include_bytes!("../../../tests/fixtures/cipherlint/C10/unsafe.py");
#[test]fn actual_python_reference_pair_parses(){
 for s in [SAFE,UNSAFE]{let a=read(s);assert_eq!(a.status,Status::Parsed,"{:?}",a.diagnostics);assert_eq!(a.syntax_errors,0);assert_eq!(a.unsupported_nodes,0);assert!(a.nodes.iter().any(|n|n.kind=="function_definition"));assert!(a.nodes.iter().any(|n|n.kind=="call"));assert_eq!(a,read(s));}
}
#[test]fn python_ast_spans_and_parents(){
 let s=b"def f():\n    return 42\n";let a=read(s);assert_eq!(a.status,Status::Parsed);assert_eq!(a.nodes[0].kind,"module");assert_eq!(a.nodes[0].parent,None);
 let lit=a.nodes.iter().find(|n|n.kind=="integer").unwrap();assert_eq!(&s[lit.span.start_byte..lit.span.end_byte],b"42");assert_eq!((lit.span.start_line,lit.span.start_column,lit.span.end_column),(2,12,14));
 for(i,n)in a.nodes.iter().enumerate().skip(1){let p=n.parent.unwrap();assert!(p<i);assert!(a.nodes[p].span.start_byte<=n.span.start_byte&&a.nodes[p].span.end_byte>=n.span.end_byte);}
}
#[test]fn malformed_python_and_parse_gaps(){
 let a=read(include_bytes!("../../../tests/fixtures/cipherlint/C10/invalid.py"));assert_eq!(a.status,Status::SyntaxError);assert!(a.syntax_errors>0);assert_eq!(a.diagnostics.len(),1);
 for s in [b"class C:\n    pass\n".as_slice(),b"x=f'{value}'\n".as_slice(),b"match x:\n    case 1:\n        pass\n".as_slice(),b"def f():\n".as_slice()]{let a=read(s);assert_ne!(a.status,Status::Parsed,"{:?}",a);assert_eq!(a.diagnostics.len(),1);}
}
#[test]fn python_utf8_byte_columns_and_encoding(){
 let a=read("# \u{e9}\nx=1\n".as_bytes());assert_eq!(a.status,Status::Parsed);assert_eq!(a.nodes.iter().find(|n|n.kind=="comment").unwrap().span.end_column,5);
 for s in [b"\xff".as_slice(),b"x=1\0".as_slice()]{assert_eq!(read(s).status,Status::InvalidEncoding);}
}
#[test]fn python_resource_bounds_and_cancel(){
 assert_eq!(read(&vec![b' ';MAX_SOURCE+1]).status,Status::ResourceLimit);
 let deep=format!("x={}1{}\n","(".repeat(300),")".repeat(300));assert_eq!(read(deep.as_bytes()).status,Status::ResourceLimit);
 let many="x=1\n".repeat(MAX_NODES/2);assert_eq!(read(many.as_bytes()).status,Status::ResourceLimit);
 assert_eq!(parse(SAFE,Instant::now()+Duration::from_secs(1),&AtomicBool::new(true)),Err(Failure::Cancelled));
 assert_eq!(parse(SAFE,Instant::now(),&AtomicBool::new(false)),Err(Failure::Deadline));
 assert_eq!(read(SAFE).status,Status::Parsed);
}
#[test]fn python_static_string_and_no_resolution(){
 let a=read(br#"open("/tmp/synthetic-marker", "w").write("not executed")"#);assert_eq!(a.status,Status::Parsed,"{:?}",a.diagnostics);
}
