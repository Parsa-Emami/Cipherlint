// SPDX-License-Identifier: Apache-2.0
//! Local runtime and metadata validation. No scan admission or source execution.
mod contracts;
mod storage;
mod scan_cli;
mod discovery;
mod budget_frontend;
mod syntax_frontend;
mod ir_frontend;
mod flow_frontend;
mod rule_frontend;
mod randomness_frontend;
mod key_nonce_frontend;
mod hash_kdf_frontend;
mod tls_frontend;
mod findings_frontend;
mod diagnostics;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use std::thread;
use std::time::{Duration, Instant};
use tree_sitter::{Language, Parser};

const VERSION: &str = env!("CARGO_PKG_VERSION");
fn health() -> String {
    format!(r#"{{"protocolVersion":1,"status":"ready","engineVersion":"{}","runtimeReady":true,"scannerReady":false,"grammars":["php","python"]}}"#, VERSION)
}
fn parser_check(language: Language, source: &str) -> Result<(), String> {
    let mut parser = Parser::new();
    parser.set_language(&language).map_err(|_| "grammar ABI unavailable".to_string())?;
    let tree = parser.parse(source, None).ok_or("grammar probe failed")?;
    if tree.root_node().has_error() { return Err("grammar probe invalid".into()); }
    Ok(())
}
fn verify_providers() -> Result<(), String> {
    parser_check(tree_sitter_php::LANGUAGE_PHP.into(), "<?php function f() { return 1; }")?;
    parser_check(tree_sitter_python::LANGUAGE.into(), "def f():\n    return 1\n")?;
    Ok(())
}
fn token_valid(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn authorized(line: &[u8], token: &str) -> bool {
    let expected = format!("HEALTH {token}\n");
    if line.len() != expected.len() { return false; }
    line.iter().zip(expected.bytes()).fold(0u8, |acc, (a,b)| acc | (*a ^ b)) == 0
}
fn handle(mut stream: TcpStream, token: &str) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_millis(100)))?;
    stream.set_write_timeout(Some(Duration::from_millis(300)))?;
    let deadline = Instant::now() + Duration::from_millis(500);
    let mut input = Vec::with_capacity(72);
    while input.len() < 80 && Instant::now() < deadline {
        let mut byte = [0];
        match stream.read(&mut byte) {
            Ok(0) => return Ok(()),
            Ok(_) => { input.push(byte[0]); if byte[0] == b'\n' { break; } }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => continue,
            Err(e) => return Err(e),
        }
    }
    if authorized(&input, token) { writeln!(stream, "{}", health())?; }
    Ok(())
}
fn serve() -> Result<(), String> {
    let token = std::env::var("CIPHERLINT_RUNTIME_TOKEN").map_err(|_| "missing runtime credential")?;
    if !token_valid(&token) { return Err("invalid runtime credential".into()); }
    verify_providers()?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("engine bind failed: {e}"))?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&stop);
    // The supervisor owns stdin. EOF also ends the engine if its parent dies.
    thread::spawn(move || { let mut input = [0]; let _ = io::stdin().read(&mut input); signal.store(true, Ordering::Release); });
    println!("ENGINE_PORT={}", listener.local_addr().map_err(|e| e.to_string())?.port());
    io::stdout().flush().map_err(|e| e.to_string())?;
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => { let _ = handle(stream, &token); }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("engine accept failed: {e}")),
        }
    }
    Ok(())
}
fn main() {
    let os_args: Vec<_> = std::env::args_os().skip(1).collect();
    let args: Vec<String> = match os_args.into_iter().map(|a|a.into_string()).collect::<Result<_,_>>() {Ok(a)=>a,Err(_)=>std::process::exit(scan_cli::invalid_arguments())};
    if args.first().map(String::as_str)==Some("__analysis-worker"){
        if cipherlint_core::budget::constrain_self().is_err(){std::process::exit(scan_cli::error("provider_unavailable",3))}
        let args=&args[1..];
        if !(matches!(args.first().map(String::as_str),Some("scan"|"discover"|"parse-php"|"parse-python"|"crypto-ir"|"data-flow"|"evaluate-rules"|"check-randomness"|"check-key-nonce"|"check-hash-kdf"|"check-tls"|"check-findings"))){std::process::exit(scan_cli::invalid_arguments())}
        std::process::exit(discovery::run(args,true));
    }
    if matches!(args.first().map(String::as_str),Some("scan"|"discover"|"parse-php"|"parse-python"|"crypto-ir"|"data-flow"|"evaluate-rules"|"check-randomness"|"check-key-nonce"|"check-hash-kdf"|"check-tls"|"check-findings")){std::process::exit(discovery::run(&args,false));}
    if args.first().map(String::as_str)==Some("diagnose"){std::process::exit(diagnostics::run(&args));}
    if args.first().map(String::as_str)==Some("findings-digest"){std::process::exit(findings_frontend::digest_cli(&args));}
    if args.first().map(String::as_str)==Some("tls-digest"){std::process::exit(tls_frontend::digest_cli(&args));}
    if args.first().map(String::as_str)==Some("hash-kdf-digest"){std::process::exit(hash_kdf_frontend::digest_cli(&args));}
    if args.first().map(String::as_str)==Some("compile-rules"){std::process::exit(rule_frontend::compile_cli(&args));}
    if matches!(args.first().map(String::as_str),Some("policy")){std::process::exit(scan_cli::run(&args));}
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["--version"] => { println!("cipherlint {VERSION}"); Ok(()) }
        ["--help"] => { println!("CipherLint {VERSION}\nUsage: cipherlint --version | --help | serve | diagnose [--store ROOT] | validate input|result | storage put ROOT OP OBJECT | storage get ROOT OBJECT | scan --config - --root DIR [--fail-on LEVEL] [--cancel] | discover --config - --root DIR [--ignore PREFIX] [--cancel] | parse-php --config - --root DIR [--ignore PREFIX] [--cancel] | parse-python --config - --root DIR [--ignore PREFIX] [--cancel] | crypto-ir --config - --root DIR [--ignore PREFIX] [--cancel] | data-flow --config - --root DIR [--ignore PREFIX] [--cancel] | compile-rules --pack -|builtin|randomness|key-nonce [--cancel] | evaluate-rules --config - --root DIR [--ignore PREFIX] [--cancel] | check-randomness --config - --root DIR [--ignore PREFIX] [--cancel] | check-key-nonce --config - --root DIR [--ignore PREFIX] [--cancel] | findings-digest | check-findings --config - --root DIR [--format json|sarif] [--baseline] [--ignore PREFIX] [--cancel] | tls-digest | check-tls --config - --root DIR [--ignore PREFIX] [--cancel] | hash-kdf-digest | check-hash-kdf --config - --root DIR [--ignore PREFIX] [--cancel] | policy --report - [--fail-on LEVEL] [--cancel]\nScan performs bounded local PHP/Python candidate analysis; policy evaluates imported reports only. No source execution. Use check-findings for detailed JSON, SARIF and baseline."); Ok(()) }
        ["serve"] => serve(),
        ["storage", "put", root, op, object] => std::process::exit(storage::put(root, op, object)),
        ["storage", "get", root, object] => std::process::exit(storage::get(root, object)),
        ["validate", kind @ ("input" | "result")] => std::process::exit(contracts::cli(kind, false)),
        ["validate", kind @ ("input" | "result"), "--cancel"] => std::process::exit(contracts::cli(kind, true)),
        _ => Err("unsupported command; use --help".into()),
    };
    if let Err(error) = result { eprintln!("CipherLint: {error}"); std::process::exit(2); }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn actual_grammars() { verify_providers().unwrap(); }
    #[test] fn credential_boundary() {
        let token = "a".repeat(64);
        assert!(token_valid(&token));
        assert!(!token_valid("bad"));
        assert!(authorized(format!("HEALTH {token}\n").as_bytes(), &token));
        assert!(!authorized(format!("SCAN {token}\n").as_bytes(), &token));
        assert!(!authorized(format!("HEALTH {}\n", "b".repeat(64)).as_bytes(), &token));
    }
    #[test] fn readiness_is_not_scanner_readiness() {
        assert!(health().contains(r#""scannerReady":false"#));
        assert!(health().contains(r#""runtimeReady":true"#));
    }
}
