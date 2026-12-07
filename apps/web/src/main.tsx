import { StrictMode, useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import project from './generated/project.json';
import { validateRuntimeConfig } from './lib/runtime-config.mjs';
import { validateDomainContract, validateFindingIdentities, validateBaselineEvaluation } from './lib/domain-contract.mjs';
import { exportFindings } from './lib/export-findings.mjs';
import { inspectJson } from './lib/preview.mjs';
import Findings, { type Report } from './pages/Findings';
import Quality, {type QualityReport} from './pages/Quality';
import {validateQualityReport} from './lib/quality-report.mjs';
import Performance, {type PerformanceReport} from './pages/Performance';
import {validatePerformanceReport} from './lib/performance-report.mjs';
import Readiness from './pages/Readiness';
import './styles.css';

type Runtime = { projectId: string; apiBasePath: string; engineEnabled: false; maxPreviewBytes: number };
type Route = 'workspace' | 'roadmap';
function route(): Route { return location.hash === '#roadmap' ? 'roadmap' : 'workspace'; }

function App({ config }: { config: Runtime }) {
  const [runtime, setRuntime] = useState<'checking' | 'ready' | 'unavailable'>('checking');
  useEffect(() => {
    let active = true;
    const controller = new AbortController();
    const check = async () => {
      try {
        const response = await fetch('/api/v1/engine/health', { cache: 'no-store', credentials: 'omit', signal: AbortSignal.any([controller.signal, AbortSignal.timeout(2500)]) });
        const value = await response.json();
        if (!response.ok || value.protocolVersion !== 1 || value.status !== 'ready' || value.runtimeReady !== true || value.scannerReady !== false || !/^\d+\.\d+\.\d+$/.test(value.engineVersion) || JSON.stringify(value.grammars) !== '["php","python"]') throw Error('Unavailable');
        if (active) setRuntime('ready');
      } catch { if (active) setRuntime('unavailable'); }
    };
    void check(); const timer = setInterval(() => { void check(); }, 5000);
    return () => { active = false; clearInterval(timer); controller.abort(); };
  }, []);
  const [page, setPage] = useState<Route>(route);
  const [query, setQuery] = useState('');
  const [stage, setStage] = useState('all');
  const [preview, setPreview] = useState<{ name: string; bytes: number; fields: string[]; report?: Report; quality?: QualityReport; performance?: PerformanceReport; importGeneration?: number; contract?: 'input' | 'result' | 'policy' | 'inventory' | 'php-syntax' | 'python-syntax' | 'crypto-ir' | 'data-flow' | 'rule-pack' | 'rule-evaluation' | 'weak-randomness' | 'key-nonce' | 'hash-kdf' | 'tls-verification' | 'stable-findings' | 'baseline-evaluation' | 'quality-evaluation' | 'performance-evaluation' | 'cli-error'; exportWire?: string; tlsVerification?: {status:string;coverage:{parsed:number;file_count:number;active_count:number;suppressed_count:number;unresolved:number};files:{path:string;findings:{rule_id:string;disposition:string;remediation:string}[]}[]}; hashKdf?: {status:string;coverage:{parsed:number;file_count:number;finding_count:number;unresolved:number};files:{path:string;findings:{rule_id:string;severity:string;confidence:string}[]}[]}; keyNonce?: {status:string;coverage:{parsed:number;file_count:number;finding_count:number;unknown_origins:number;unresolved_aead:number};files:{path:string;findings:{rule_id:string;severity:string;confidence:string;explanation:string;remediation:string}[]}[]}; randomness?: {status:string;coverage:{parsed:number;file_count:number;key_count:number;unknown_keys:number};findings:{rule_id:string;severity:string;confidence:string;explanation:string;remediation:string}[]}; ruleOutcome?: {kind:string;status:string;digest:string;pack:{rules:unknown[]};matches?:unknown[]}; dataFlow?: {status:string;coverage:{file_count:number;parsed:number;fact_count:number;unknown_origins:number;unknown_calls:number}}; cryptoIr?: {status:string;coverage:{file_count:number;parsed:number;fact_count:number;unknown_calls:number}}; phpSyntax?: {kind:string;status:string;coverage:{file_count:number;parsed:number;syntax_error:number;unsupported_syntax:number;invalid_encoding:number;resource_limit:number}}; inventory?: {file_count:number; total_bytes:number}; policy?: {status:string; exit_code:number; matched_findings:number; threshold:string} } | null>(null);
  const [error, setError] = useState('');
  const busy = useRef(false);
  const [importing, setImporting] = useState(false);
  const generation = useRef(0);
  const fileInput=useRef<HTMLInputElement>(null);
  useEffect(() => {
    const onRoute = () => { setPage(route()); document.getElementById('content')?.focus(); };
    addEventListener('hashchange', onRoute);
    return () => removeEventListener('hashchange', onRoute);
  }, []);
  async function importFile(file: File | undefined) {
    if (!file) return;
    const current = ++generation.current;
    setError(''); setImporting(false);
    if (file.size > config.maxPreviewBytes) { setError('File exceeds the preview limit.'); return; }
    setImporting(true);
    try {
      let text: string;
      try { text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(await file.arrayBuffer()); }
      catch { throw new Error('invalid_json'); }
      if (current !== generation.current) return;
      const result = inspectJson(text, config.maxPreviewBytes);
      let contract: 'input' | 'result' | 'policy' | 'inventory' | 'php-syntax' | 'python-syntax' | 'crypto-ir' | 'data-flow' | 'rule-pack' | 'rule-evaluation' | 'weak-randomness' | 'key-nonce' | 'hash-kdf' | 'tls-verification' | 'stable-findings' | 'baseline-evaluation' | 'quality-evaluation' | 'performance-evaluation' | 'cli-error' | undefined;
      if (Object.hasOwn(result.value, 'schema_version') || Object.hasOwn(result.value, 'scan_id') || Object.hasOwn(result.value, 'request_id')) {
        contract = result.value.kind === 'performance-evaluation' ? 'performance-evaluation' : result.value.kind === 'quality-evaluation' ? 'quality-evaluation' : result.value.kind === 'cli-error' ? 'cli-error' : result.value.kind === 'baseline-evaluation' ? 'baseline-evaluation' : result.value.kind === 'stable-findings' ? 'stable-findings' : result.value.kind === 'tls-verification' ? 'tls-verification' : result.value.kind === 'hash-kdf' ? 'hash-kdf' : result.value.kind === 'key-nonce' ? 'key-nonce' : result.value.kind === 'weak-randomness' ? 'weak-randomness' : result.value.kind === 'rule-pack' ? 'rule-pack' : result.value.kind === 'rule-evaluation' ? 'rule-evaluation' : result.value.kind === 'data-flow' ? 'data-flow' : result.value.kind === 'crypto-ir' ? 'crypto-ir' : result.value.kind === 'python-syntax' ? 'python-syntax' : result.value.kind === 'php-syntax' ? 'php-syntax' : result.value.kind === 'source-inventory' ? 'inventory' : result.value.kind === 'policy-evaluation' ? 'policy' : Object.hasOwn(result.value, 'request_id') ? 'input' : 'result';
        if (contract === 'performance-evaluation') validatePerformanceReport(text); else if (contract === 'quality-evaluation') validateQualityReport(text); else if (contract === 'baseline-evaluation') await validateBaselineEvaluation(text); else if (contract === 'stable-findings') await validateFindingIdentities(text); else validateDomainContract(contract, text);
        if (contract === 'cli-error') throw new Error('Analysis incomplete: ' + JSON.parse(text).code + '. No successful analysis result was imported.');
      }
      if (current === generation.current) setPreview({ name: file.name, fields: result.fields, bytes: result.bytes, contract, importGeneration:current, performance:contract === 'performance-evaluation' ? result.value as PerformanceReport : undefined, quality:contract === 'quality-evaluation' ? result.value as QualityReport : undefined, report: (contract === 'result' || contract === 'stable-findings' || contract === 'baseline-evaluation') ? result.value as Report : undefined, exportWire: contract === 'stable-findings' ? text : undefined, tlsVerification: contract === 'tls-verification' ? JSON.parse(text) : undefined, hashKdf: contract === 'hash-kdf' ? JSON.parse(text) : undefined, keyNonce: contract === 'key-nonce' ? JSON.parse(text) : undefined, randomness: contract === 'weak-randomness' ? JSON.parse(text) : undefined, ruleOutcome: (contract === 'rule-pack' || contract === 'rule-evaluation') ? JSON.parse(text) : undefined, dataFlow: contract === 'data-flow' ? JSON.parse(text) : undefined, cryptoIr: contract === 'crypto-ir' ? JSON.parse(text) : undefined, phpSyntax: (contract === 'php-syntax' || contract === 'python-syntax') ? JSON.parse(text) : undefined, inventory: contract === 'inventory' ? JSON.parse(text) : undefined, policy: contract === 'policy' ? JSON.parse(text) : undefined });
    } catch (reason) {
      if (current === generation.current) setError(reason instanceof Error ? reason.message : 'Unable to read this file.');
    } finally { if (current === generation.current) setImporting(false); }
  }
  async function downloadFindings(format: 'json' | 'sarif') {
    if (!preview?.exportWire || busy.current || importing) return;
    const current = generation.current; busy.current = true;
    try {
      const wire = await exportFindings(preview.exportWire, format);
      if (current !== generation.current) return;
      const url = URL.createObjectURL(new Blob([wire], {type:'application/json'}));
      try { const a = document.createElement('a'); a.href = url; a.download = format === 'sarif' ? 'cipherlint.sarif' : 'cipherlint.json'; a.click(); }
      finally { setTimeout(() => URL.revokeObjectURL(url), 1000); }
    } catch (reason) { if (current === generation.current) setError(reason instanceof Error ? reason.message : 'Export failed.'); }
    finally { busy.current = false; }
  }
  const tasks = project.tasks.filter(task => (stage === 'all' || task.stage === stage) && `${task.id} ${task.title}`.toLowerCase().includes(query.toLowerCase()));
  return <div className="app" style={{ '--accent': project.accent } as React.CSSProperties}>
    <a className="skip" href="#content" onClick={e=>{e.preventDefault();document.getElementById("content")?.focus();}}>Skip to content</a>
    <header><a className="brand" href="#workspace"><span className="mark" aria-hidden="true">{project.name.slice(0, 1)}</span>{project.name}</a><nav aria-label="Main"><a href="#workspace" aria-current={page === 'workspace' ? 'page' : undefined}>Workspace</a><a href="#roadmap" aria-current={page === 'roadmap' ? 'page' : undefined}>Roadmap</a></nav><span className="badge">Foundation · 0.0.1</span></header>
    <main id="content" tabIndex={-1}>
      <div className="eyebrow">{project.mode.replaceAll('-', ' ')} · browser workspace</div>
      <h1>{page === 'workspace' ? project.title : 'A clear path to release.'}</h1>
      <p className="intro">{page === 'workspace' ? project.description : 'Track the product plan separately from the web foundation. Each task includes an acceptance target.'}</p>
      {page === 'workspace' ? <>
        <section className="notice" aria-label="Availability"><span className="dot"/><span aria-live="polite" data-testid="engine-health">{runtime === 'ready' ? 'Local Rust runtime ready.' : runtime === 'checking' ? 'Checking local runtime…' : 'Local runtime unavailable; web-only mode.'} Scanner not available in the browser; use the local CLI for bounded analysis. No security results are produced by this page.</span></section>
        <Readiness/>
        <div className={(preview?.report || preview?.quality || preview?.performance) ? 'grid report-grid' : 'grid'}><section className="panel"><div className="eyebrow">Local file preview</div><h2>Inspect a document</h2><p>Choose a JSON report to browse findings, coverage and remediation, or inspect other supported metadata. The file stays in memory in this tab and is not uploaded or saved. Reports exported by the local storage CLI can be validated here.</p><label className="file-button">Choose JSON file<input ref={fileInput} aria-label="Choose JSON file" type="file" accept=".json,application/json" onChange={event => { void importFile(event.target.files?.[0]); event.target.value = ''; }}/></label><p className="muted">Maximum {Math.round(config.maxPreviewBytes / 1024)} KiB · local JSON and versioned contract validation</p>
          {importing && <p aria-live="polite">Validating local file… <button type="button" onClick={()=>{generation.current++;setImporting(false);setError('Import cancelled.');fileInput.current?.focus();}}>Cancel import</button></p>}
          {error && <p role="alert" className="error">{error}{preview ? " Previous preview retained; it is not the result of this failed operation." : ""}</p>}
          {!preview && !importing && !error && <p className="muted">No report selected. Choose a local JSON report to begin.</p>}
          {preview && <div className="preview" role="status"><h3>{preview.name}</h3><p>{preview.bytes} bytes · {preview.fields.length} top-level fields</p><ul>{preview.fields.slice(0, 30).map(field => <li key={field}><code>{field}</code></li>)}</ul><p className="muted">{preview.contract ? 'CipherLint v1 ' + preview.contract + ' contract valid locally. Findings are not independently verified; no scan was performed.' : 'JSON structure checked. Not a validated CipherLint domain contract.'}</p>{preview.performance && <Performance key={preview.importGeneration} report={preview.performance}/>} {preview.quality && <Quality key={preview.importGeneration} report={preview.quality}/>} {preview.report && <Findings key={preview.importGeneration} report={preview.report} onDownload={preview.exportWire && !importing ? format=>void downloadFindings(format) : undefined}/>} {preview.tlsVerification && <section data-testid="tls-verification-outcome"><p>TLS verification: {preview.tlsVerification.status} · {preview.tlsVerification.coverage.parsed}/{preview.tlsVerification.coverage.file_count} parsed · {preview.tlsVerification.coverage.active_count} active · {preview.tlsVerification.coverage.suppressed_count} suppressed test findings · {preview.tlsVerification.coverage.unresolved} unresolved. Candidate analysis only; imported evidence is not authenticated.</p>{preview.tlsVerification.files.flatMap(file=>file.findings.map((f,i)=><p key={file.path+':'+i}><strong>{f.rule_id} ({f.disposition})</strong> · {file.path} — {f.remediation}</p>))}</section>}{preview.hashKdf && <section data-testid="hash-kdf-outcome"><p>Hash and KDF: {preview.hashKdf.status} · {preview.hashKdf.coverage.parsed}/{preview.hashKdf.coverage.file_count} parsed · {preview.hashKdf.coverage.finding_count} findings · {preview.hashKdf.coverage.unresolved} unresolved contexts. Candidate analysis only; a non-finding is not a security guarantee.</p>{preview.hashKdf.files.flatMap(file=>file.findings.map((f,i)=><p key={file.path+':'+i}><strong>{f.rule_id} ({f.severity}, {f.confidence} confidence)</strong> · {file.path}</p>))}</section>}{preview.keyNonce && <section data-testid="key-nonce-outcome"><p>Key and nonce: {preview.keyNonce.status} · {preview.keyNonce.coverage.parsed}/{preview.keyNonce.coverage.file_count} parsed · {preview.keyNonce.coverage.finding_count} findings · {preview.keyNonce.coverage.unknown_origins} unknown origins · {preview.keyNonce.coverage.unresolved_aead} unresolved AEAD calls. Candidate analysis only; not a full scan.</p>{preview.keyNonce.files.flatMap(file=>file.findings.map((f,i)=><p key={file.path+':'+i}><strong>{f.rule_id} ({f.severity}, {f.confidence} confidence)</strong> · {file.path} — {f.explanation} {f.remediation}</p>))}</section>}{preview.randomness && <section data-testid="randomness-outcome"><p>Weak randomness: {preview.randomness.status} · {preview.randomness.coverage.parsed}/{preview.randomness.coverage.file_count} parsed · {preview.randomness.findings.length} findings · {preview.randomness.coverage.unknown_keys} unknown keys. Candidate key provenance only; not a full scan.</p>{preview.randomness.findings.map((f,i)=><p key={i}><strong>{f.rule_id} ({f.severity}, {f.confidence} confidence)</strong> — {f.explanation} {f.remediation}</p>)}</section>}{preview.ruleOutcome && <p data-testid="rule-outcome">Rule pack: {preview.ruleOutcome.status} · {preview.ruleOutcome.pack.rules.length} rules · {preview.ruleOutcome.matches?.length ?? 0} candidate matches · SHA-256 {preview.ruleOutcome.digest}. Imported digest unverified; no security scan performed.</p>}{preview.dataFlow && <p data-testid="data-flow-outcome">Data flow: {preview.dataFlow.status} · {preview.dataFlow.coverage.parsed}/{preview.dataFlow.coverage.file_count} parsed · {preview.dataFlow.coverage.fact_count} candidate facts · {preview.dataFlow.coverage.unknown_origins} unknown origins · {preview.dataFlow.coverage.unknown_calls} unrecognized calls. Bounded syntactic provenance only; no security scan performed.</p>}{preview.cryptoIr && <p data-testid="crypto-ir-outcome">CryptoIR: {preview.cryptoIr.status} · {preview.cryptoIr.coverage.parsed}/{preview.cryptoIr.coverage.file_count} parsed · {preview.cryptoIr.coverage.fact_count} candidate facts · {preview.cryptoIr.coverage.unknown_calls} unrecognized calls. Syntactic candidates only; no security scan performed.</p>}{preview.phpSyntax && <p data-testid={preview.phpSyntax.kind + "-outcome"}>{preview.phpSyntax.kind === "php-syntax" ? "PHP" : "Python"} syntax: {preview.phpSyntax.status} · {preview.phpSyntax.coverage.parsed}/{preview.phpSyntax.coverage.file_count} parsed · {preview.phpSyntax.coverage.syntax_error} syntax errors · {preview.phpSyntax.coverage.unsupported_syntax} unsupported · {preview.phpSyntax.coverage.invalid_encoding} encoding errors · {preview.phpSyntax.coverage.resource_limit} resource limits. No security scan performed.</p>}{preview.inventory && <p data-testid="inventory-outcome">Imported inventory: {preview.inventory.file_count} source files · {preview.inventory.total_bytes} bytes. No scan performed.</p>}{preview.policy && <p data-testid="policy-outcome">Imported policy outcome: {preview.policy.status} · exit {preview.policy.exit_code} · {preview.policy.matched_findings} at or above {preview.policy.threshold}. Report authenticity unverified.</p>}<button onClick={() => { generation.current++; setImporting(false); setError(''); setPreview(null); fileInput.current?.focus(); }}>Clear preview</button></div>}
        </section><section className="panel"><div className="eyebrow">Product contract</div><h2>{project.documentType.replaceAll('-', ' ')}</h2><p>The engine will enforce these domain guarantees.</p><ul className="invariants">{project.invariants.map(invariant => <li key={invariant}>{invariant}</li>)}</ul><a className="text-link" href="#roadmap">Explore the implementation plan <span aria-hidden="true">→</span></a></section></div>
        <section className="panel"><div className="eyebrow">Web foundation</div><h2>Release preparation</h2><div className="milestones">{project.webTasks.map(task => <article key={task.id}><span className="task-id">{task.id}</span><h3>{task.title}</h3><span className={'state ' + task.status}>{task.status.replaceAll('_', ' ')}</span></article>)}</div></section>
      </> : <section className="panel"><div className="filters"><label>Search tasks<input value={query} onChange={event => setQuery(event.target.value)} placeholder="ID or task title" type="search"/></label><label>Stage<select value={stage} onChange={event => setStage(event.target.value)}><option value="all">All stages</option>{[...new Set(project.tasks.map(task => task.stage))].map(value => <option key={value} value={value}>{value}</option>)}</select></label></div><p aria-live="polite" className="muted">{tasks.length} of {project.tasks.length} product tasks</p><ol className="tasks">{tasks.map(task => <li key={task.id}><div className="task-line"><span className="task-id">{task.id}</span><h2>{task.title}</h2><span className="state">{task.status.replaceAll('_', ' ')}</span></div><p>{task.acceptance.join(' ')}</p><p className="muted">Stage: {task.stage} · Prerequisites: {task.dependsOn.join(', ') || 'None'}</p></li>)}</ol>{tasks.length === 0 && <p>No matching tasks.</p>}</section>}
    </main><footer><span>{project.name}</span><span>No telemetry · No automatic file uploads</span></footer>
  </div>;
}

const root = createRoot(document.getElementById('root')!);
fetch('/runtime-config.json', { cache: 'no-store', credentials: 'omit' }).then(async response => {
  if (!response.ok) throw new Error('Workspace configuration is unavailable.');
  return validateRuntimeConfig(await response.json(), project.slug) as Runtime;
}).then(config => root.render(<StrictMode><App config={config}/></StrictMode>)).catch(() => {
  root.render(<main className="startup-error"><h1>Workspace unavailable</h1><p>The workspace configuration could not be loaded. Reload the page or contact the operator.</p></main>);
});
