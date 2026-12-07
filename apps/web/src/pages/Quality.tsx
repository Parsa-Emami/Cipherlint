// SPDX-License-Identifier: Apache-2.0
import {useState} from 'react';
type Group={split:string;language:string;rule:string;samples:number;incomplete:number;tp:number;fp:number;fn:number;tn:number;precision_bp:number;recall_bp:number;f1_bp:number};
export type QualityReport={dataset_version:string;dataset_sha256:string;engine_version:string;binary_sha256:string;rule_pack_digest:string;groups:Group[];cases:{id:string;split:string;language:string;target_rule:string;expected:string[];observed:string[];status:string}[]};
const percent=(n:number)=>n<0?'Undefined':(n/100).toFixed(2)+'%';
export default function Quality({report}:{report:QualityReport}){
 const [split,setSplit]=useState('held-out'),[language,setLanguage]=useState('all');
 const groups=report.groups.filter(g=>g.split===split&&g.language===language);
 const cases=report.cases.filter(c=>c.split===split&&(language==='all'||c.language===language));
 const mismatches=cases.filter(c=>JSON.stringify(c.expected)!==JSON.stringify(c.observed)||c.status==='incomplete');
 return <section data-testid="quality-outcome" aria-label="Quality benchmark">
 <h4>Precision and recall benchmark</h4><p>Dataset {report.dataset_version} · Engine {report.engine_version} · {report.cases.length} synthetic cases.</p>
 <p className="viewer-warning">Self-reviewed public synthetic labels, not independent or representative field accuracy. Binary case-rule presence, not finding localization. Incomplete cases remain in the counts. Imported evidence is not authenticated.</p>
 <div className="viewer-filters"><label>Benchmark split<select aria-label="Benchmark split" value={split} onChange={e=>setSplit(e.target.value)}><option value="held-out">Held-out</option><option value="development">Development</option></select></label><label>Benchmark language<select aria-label="Benchmark language" value={language} onChange={e=>setLanguage(e.target.value)}><option value="all">All</option><option value="php">PHP</option><option value="python">Python</option></select></label></div>
 <p>{cases.length} cases · {cases.filter(c=>c.status==='incomplete').length} incomplete</p>
 <div style={{overflowX:'auto'}}><table className="quality-table"><caption>Per-rule and micro-averaged metrics</caption><thead><tr>{['Rule','TP','FP','FN','TN','Precision','Recall','F1'].map(s=><th scope="col" key={s}>{s}</th>)}</tr></thead><tbody>{groups.map(g=><tr key={g.rule}><th scope="row">{g.rule==='all'?'Micro total':g.rule}</th><td>{g.tp}</td><td>{g.fp}</td><td>{g.fn}</td><td>{g.tn}</td><td>{percent(g.precision_bp)}</td><td>{percent(g.recall_bp)}</td><td>{percent(g.f1_bp)}</td></tr>)}</tbody></table></div>
 <details><summary>Label mismatches and incomplete cases ({mismatches.length})</summary><ul>{mismatches.map(c=><li key={c.id}>{c.id} · {c.status} · expected {c.expected.join(', ')||'none'} · observed {c.observed.join(', ')||'none'}</li>)}</ul></details>
 <details><summary>Benchmark identities</summary><p>Dataset: <code>{report.dataset_sha256}</code></p><p>Binary: <code>{report.binary_sha256}</code></p><p>Rule bundle: <code>{report.rule_pack_digest}</code></p></details>
 </section>
}
