// SPDX-License-Identifier: Apache-2.0
import { useMemo, useState } from 'react';

type Severity = 'info'|'low'|'medium'|'high'|'critical';
type Confidence = 'low'|'medium'|'high';
type Span = {start_byte:number;end_byte:number;start_line:number;start_column:number;end_line:number;end_column:number};
type LegacyFinding = {finding_id:string;rule_id:string;severity:Severity;confidence:Confidence;language:string;path:string;start:{line:number;column:number};end:{line:number;column:number};explanation:string;remediation:string};
type StableFinding = {id:string;rule_id:string;rule_version:string;language:string;path:string;api:string;category:string;occurrence:number;span:Span;matched_facts:Span[];pack_digest:string;disposition:string;explanation:string;remediation:string;limitation:string};
type StableReport = {kind:'stable-findings';status:'evaluated'|'incomplete';digest:string;coverage:{parsed:number;file_count:number;finding_count:number;suppressed_count:number;unresolved:number;ignored_entries:number;unsupported_entries:number};files:{path:string;language:string;parsed:boolean;bytes:number;unresolved:number}[];findings:StableFinding[]};
type BaselineReport = {kind:'baseline-evaluation';status:'evaluated'|'incomplete';report:StableReport;baseline:{evaluated_at:number;active_count:number;suppressed_count:number;unused_entry_ids:string[];entries:{finding_id:string;rationale:string;expires_at:number}[];decisions:{finding_id:string;status:string}[]}};
type LegacyReport = {scan_id:string;status:'complete'|'partial'|'failed'|'unverified';engine_version:string;rule_pack_digest:string;source_digest:string;findings:LegacyFinding[];coverage:{complete:boolean;files_discovered:number;files_analyzed:number;files_skipped:number;files_failed:number;diagnostics:{code:string;path:string;message:string}[]}};
export type Report = StableReport|BaselineReport|LegacyReport;
type Row = {id:string;rule:string;severity:Severity;confidence:Confidence;language:string;path:string;line:number;column:number;endLine:number;endColumn:number;disposition:string;explanation:string;remediation:string;stable?:StableFinding;exception?:{rationale:string;expires_at:number};historical?:boolean};
const rank:Record<Severity,number>={info:0,low:1,medium:2,high:3,critical:4};
const compare=(a:string,b:string)=>a<b?-1:a>b?1:0;
const PAGE_SIZE=25;
function legacy(r:Report):r is LegacyReport{return 'scan_id' in r}
function baseline(r:Report):r is BaselineReport{return !legacy(r)&&r.kind==='baseline-evaluation'}
function stable(r:Report):StableReport|null{return legacy(r)?null:baseline(r)?r.report:r}
// The caller admits only strictly validated contracts. Stable candidate v1 has
// no severity/confidence fields; the fixed C14–C17 policy is high/medium.
// Do not silently invent severity for arbitrary future rules or wire versions.
function rowsFor(report:Report):Row[]{
 if(legacy(report))return report.findings.map(f=>({id:f.finding_id,rule:f.rule_id,severity:f.severity,confidence:f.confidence,language:f.language,path:f.path,line:f.start.line,column:f.start.column,endLine:f.end.line,endColumn:f.end.column,disposition:'not_recorded',explanation:f.explanation,remediation:f.remediation}));
 const source=stable(report)!;
 const entries=new Map(baseline(report)?report.baseline.entries.map(e=>[e.finding_id,e]):[]);
 const decisions=new Map(baseline(report)?report.baseline.decisions.map(d=>[d.finding_id,d.status]):[]);
 return source.findings.map(f=>({id:f.id,rule:f.rule_id,severity:'high',confidence:'medium',language:f.language,path:f.path,line:f.span.start_line,column:f.span.start_column,endLine:f.span.end_line,endColumn:f.span.end_column,disposition:decisions.get(f.id)??f.disposition,explanation:f.explanation,remediation:f.remediation,stable:f,exception:entries.get(f.id),historical:baseline(report)}));
}
const label=(s:string)=>s.replaceAll('_',' ');
export default function Findings({report,onDownload}:{report:Report;onDownload?:(format:'json'|'sarif')=>void}){
 const [query,setQuery]=useState(''),[severity,setSeverity]=useState('all'),[language,setLanguage]=useState('all'),[disposition,setDisposition]=useState('all'),[rule,setRule]=useState('all'),[order,setOrder]=useState('severity'),[page,setPage]=useState(0);
 const [view,setView]=useState<'details'|'table'>('details');
 const rows=useMemo(()=>rowsFor(report),[report]);
 const filtered=useMemo(()=>{
  const q=query.trim().toLowerCase();
  return rows.filter(r=>(severity==='all'||r.severity===severity)&&(language==='all'||r.language===language)&&(disposition==='all'||r.disposition===disposition)&&(rule==='all'||r.rule===rule)&&(!q||[r.id,r.rule,r.path,r.explanation,r.remediation].some(s=>s.toLowerCase().includes(q))))
   .sort((a,b)=>(order==='severity'?rank[b.severity]-rank[a.severity]:0)||compare(a.path,b.path)||a.line-b.line||a.column-b.column||compare(a.id,b.id));
 },[rows,query,severity,language,disposition,rule,order]);
 const current=Math.min(page,Math.max(0,Math.ceil(filtered.length/PAGE_SIZE)-1)),visible=filtered.slice(current*PAGE_SIZE,(current+1)*PAGE_SIZE);
 const source=stable(report);
 const testId=legacy(report)?'report-findings-outcome':baseline(report)?'baseline-outcome':'stable-findings-outcome';
 const options=(values:string[])=>[...new Set(values)].sort(compare);
 const reset=()=>{setQuery('');setSeverity('all');setLanguage('all');setDisposition('all');setRule('all');setOrder('severity');setPage(0)};
 const total=rows.length;
 const incomplete=legacy(report)?report.status!=='complete'||!report.coverage.complete:source?.status!=='evaluated';
 return <section className="findings-viewer" data-testid={testId} aria-label="Local findings">
  <h4>Local report viewer</h4>
  {legacy(report)?<p>Report: {report.status} · {report.coverage.files_analyzed}/{report.coverage.files_discovered} analyzed · {report.coverage.files_skipped} skipped · {report.coverage.files_failed} failed. Imported evidence is not authenticated.</p>:
   baseline(report)?<p>Baseline: {report.status} · {report.baseline.active_count} active · {report.baseline.suppressed_count} suppressed · {report.baseline.unused_entry_ids.length} unused entries. Historical evaluation at {new Date(report.baseline.evaluated_at*1000).toISOString()}; re-evaluate locally before relying on suppression. Imported evidence is not authenticated.</p>:
   <p>Stable findings: {report.status} · {report.coverage.parsed}/{report.coverage.file_count} parsed · {report.coverage.finding_count} findings · {report.coverage.suppressed_count} suppressed · {report.coverage.unresolved} unresolved. Identity consistency only; imported evidence is not authenticated.</p>}
  <p className="viewer-warning">{incomplete?'Incomplete or unverified coverage — absence of findings is not a clean result.':'Reported coverage evaluated — not independent proof of security.'} Paths and evidence are metadata only. No source files are fetched, opened or executed.</p>
  {source&&<p className="muted">Candidate policy v1: high severity / medium confidence (derived from the fixed rule policy, not fields in the report). {source.coverage.ignored_entries} ignored · {source.coverage.unsupported_entries} unsupported entries.</p>}
  <div className="viewer-metrics" aria-label="Report totals"><span><strong>{total}</strong> findings</span>{(['critical','high','medium','low','info'] as Severity[]).map(s=><span key={s}><strong>{rows.filter(r=>r.severity===s).length}</strong> {s}</span>)}</div>
  {onDownload&&<div className="viewer-actions"><button type="button" onClick={()=>onDownload('json')}>Download JSON</button> <button type="button" onClick={()=>onDownload('sarif')}>Download SARIF 2.1.0</button><p className="muted">Downloads contain the original entire report, not a filtered subset.</p></div>}
  <div className="viewer-filters">
   <label>Search findings<input type="search" maxLength={256} value={query} onChange={e=>{setQuery(e.target.value);setPage(0)}} placeholder="Rule, path, ID or explanation"/></label>
   <label>Severity<select aria-label="Severity" value={severity} onChange={e=>{setSeverity(e.target.value);setPage(0)}}><option value="all">All</option>{(['critical','high','medium','low','info'] as Severity[]).map(s=><option key={s}>{s}</option>)}</select></label>
   <label>Language<select aria-label="Language" value={language} onChange={e=>{setLanguage(e.target.value);setPage(0)}}><option value="all">All</option>{options(rows.map(r=>r.language)).map(s=><option key={s}>{s}</option>)}</select></label>
   <label>Disposition<select aria-label="Disposition" value={disposition} onChange={e=>{setDisposition(e.target.value);setPage(0)}}><option value="all">All</option>{options(rows.map(r=>r.disposition)).map(s=><option key={s} value={s}>{label(s)}</option>)}</select></label>
   <label>Rule<select aria-label="Rule" value={rule} onChange={e=>{setRule(e.target.value);setPage(0)}}><option value="all">All</option>{options(rows.map(r=>r.rule)).map(s=><option key={s}>{s}</option>)}</select></label>
   <label>Sort<select aria-label="Sort" value={order} onChange={e=>{setOrder(e.target.value);setPage(0)}}><option value="severity">Severity, then location</option><option value="location">Location</option></select></label>
   <button type="button" onClick={reset}>Reset filters</button>
  </div>
  <div className="viewer-actions" role="group" aria-label="Finding presentation"><button type="button" aria-pressed={view==='details'} onClick={()=>setView('details')}>Finding details</button><button type="button" aria-pressed={view==='table'} onClick={()=>setView('table')}>Finding table</button></div>
  <p aria-live="polite" data-testid="finding-count">Showing {filtered.length} of {total} findings</p>
  {visible.length===0?<p>{total?'No findings match these filters.':'This report contains no findings. Check coverage before drawing conclusions.'}</p> :view==='table'?<div className="table-scroll" role="region" aria-label="Finding table scroll area" tabIndex={0}><table className="quality-table findings-table"><caption>Findings on this page — full details and remediation</caption><thead><tr>{['Severity','Rule and identity','Location','Confidence and disposition','Explanation and remediation','Evidence'].map(h=><th key={h} scope="col">{h}</th>)}</tr></thead><tbody>{visible.map(r=><tr key={r.id}><td>{r.severity}</td><th scope="row">{r.rule}<br/><code>{r.id}</code></th><td>{r.language} · {r.path}:{r.line}:{r.column}–{r.endLine}:{r.endColumn}</td><td>{r.confidence} · {label(r.disposition)}</td><td>{r.explanation}<br/><strong>Remediation:</strong> {r.remediation}</td><td>{r.stable?<>{r.stable.api} / {r.stable.category} · version {r.stable.rule_version} · occurrence {r.stable.occurrence}<ul>{r.stable.matched_facts.map((s,i)=><li key={i}>Line {s.start_line}:{s.start_column}–{s.end_line}:{s.end_column} · bytes {s.start_byte}–{s.end_byte}</li>)}</ul><code>{r.stable.pack_digest}</code><p>{r.stable.limitation}</p>{r.historical&&<p>Original source disposition: {label(r.stable.disposition)} · historical decision, not current authorization</p>}</>: 'Not recorded in this report'}{r.exception&&<p>{r.exception.rationale} · expiry {new Date(r.exception.expires_at*1000).toISOString()}</p>}</td></tr>)}</tbody></table></div>:<div className="finding-list">{visible.map(r=><details key={r.id} className="finding-row"><summary><span className="finding-severity">{r.severity}</span> {r.rule} · {r.path}:{r.line} · {label(r.disposition)}</summary>
   <dl><dt>Finding ID</dt><dd><code>{r.id}</code></dd><dt>Confidence</dt><dd>{r.confidence}</dd><dt>Language and location</dt><dd>{r.language} · {r.path}:{r.line}:{r.column}–{r.endLine}:{r.endColumn}</dd><dt>Explanation</dt><dd>{r.explanation}</dd><dt>Remediation</dt><dd>{r.remediation}</dd>
   {r.stable&&<><dt>Rule metadata</dt><dd>Version {r.stable.rule_version} · {r.stable.api} / {r.stable.category} · occurrence {r.stable.occurrence}</dd><dt>Matched facts:</dt><dd><ul>{r.stable.matched_facts.map((s,i)=><li key={i}>Line {s.start_line}:{s.start_column}–{s.end_line}:{s.end_column} · bytes {s.start_byte}–{s.end_byte} (exclusive)</li>)}</ul></dd><dt>Pack SHA-256</dt><dd><code>{r.stable.pack_digest}</code></dd><dt>Limitation:</dt><dd>{r.stable.limitation}</dd></>}
   {r.exception&&<><dt>Rationale</dt><dd>{r.exception.rationale}</dd><dt>Expiry (UTC)</dt><dd>{new Date(r.exception.expires_at*1000).toISOString()}</dd></>}
   {r.historical&&<><dt>Original source disposition</dt><dd>{label(r.stable!.disposition)} · historical decision, not current authorization</dd></>}
   </dl></details>)}</div>}
  {filtered.length>PAGE_SIZE&&<div className="viewer-actions"><button type="button" disabled={current===0} onClick={()=>setPage(current-1)}>Previous findings</button><span>Page {current+1} of {Math.ceil(filtered.length/PAGE_SIZE)}</span><button type="button" disabled={(current+1)*PAGE_SIZE>=filtered.length} onClick={()=>setPage(current+1)}>Next findings</button></div>}
  {source&&<details className="coverage-detail"><summary>File coverage ({source.files.length})</summary><ul>{source.files.map(f=><li key={f.path}>{f.path} · {f.parsed?'parsed':'not parsed'} · {f.unresolved} unresolved · {f.bytes} bytes</li>)}</ul><p>Rule bundle digest: <code>{source.digest}</code></p></details>}
  {legacy(report)&&<details className="coverage-detail"><summary>Coverage diagnostics ({report.coverage.diagnostics.length})</summary><ul>{report.coverage.diagnostics.map((d,i)=><li key={i}>{d.code} · {d.path} · {d.message}</li>)}</ul><p>Engine {report.engine_version} · Scan ID {report.scan_id}</p><p>Source digest: <code>{report.source_digest}</code></p><p>Rule pack digest: <code>{report.rule_pack_digest}</code></p></details>}
 </section>
}
