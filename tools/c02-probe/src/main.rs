// SPDX-License-Identifier: Apache-2.0
// Compatibility probe, not a crypto scanner.
use tree_sitter::{Language, Parser};
fn parse(lang: Language, text: &str, invalid: bool) {
    let mut parser = Parser::new();
    parser.set_language(&lang).expect("grammar ABI");
    assert_eq!(parser.parse(text,None).expect("tree").root_node().has_error(),invalid);
}
fn main() {
    parse(tree_sitter_python::LANGUAGE.into(),"def f():\n    return 1\n",false);
    parse(tree_sitter_python::LANGUAGE.into(),"def f(:\n    pass\n",true);
    parse(tree_sitter_php::LANGUAGE_PHP.into(),"<?php function f() { return 1; }",false);
    println!("C02 grammar ABI probe passed; no scanner executed");
}
