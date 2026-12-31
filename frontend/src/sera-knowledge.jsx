import React, {useState} from "react";
import {useAction, useResource} from "./workflows.jsx";

export function SeraKnowledge() {
  const {data, error: loadError, reload} = useResource("sera-knowledge");
  const {busy, error, run} = useAction();
  const [reviewId, setReview] = useState(null);
  const [ruleId, setRule] = useState(null);
  const [revisionId, setRevision] = useState(null);
  const [confirmation, confirm] = useState(null);

  const review = data?.reviews.find(item => item.id === reviewId) ?? data?.reviews[0];
  const rule = review?.rules.includes(ruleId) ? ruleId : review?.rules[0];
  const revision = data?.revisions.find(item => item.revision === revisionId) ?? data?.revisions[0];
  const report = revision?.report;
  const pending = revision?.state === "Draft";
  const canApprove = pending && report?.passed && revision.evaluation_current;
  const confirmationId = revision && `${revision.revision}:${revision.state}`;

  async function change(action, payload) {
    const result = await run("sera-knowledge", {action, ...payload});
    if (result) {
      setRevision(result.revision);
      confirm(null);
      reload();
    }
  }

  return <section className="card stack">
    <div className="card-heading"><div><h2>Rule revisions</h2>
      <p>Propose a rule change from a saved false-positive review and check it against the labeled replay cases.</p></div>
      <button className="secondary" onClick={reload} disabled={busy}>Refresh knowledge base</button>
    </div>
    {(error || loadError) && <p role="alert">{error || loadError}</p>}
    {(busy || (!data && !loadError)) && <p role="status">{busy ? "Checking rule revision…" : "Loading knowledge base…"}</p>}
    {data && (review ? <div className="stack">
      <label>False-positive review<select value={review.id} onChange={e => {setReview(e.target.value); setRule(null);}}>
        {data.reviews.map(item => <option key={item.id} value={item.id}>{item.incident} · {item.origin}</option>)}
      </select></label>
      <label>Matching rule<select value={rule} onChange={e => setRule(e.target.value)}>
        {review.rules.map(id => <option key={id} value={id}>{id}</option>)}
      </select></label>
      <p>Proposed exclusion · {review.metric} = {String(review.value)}</p>
      <button className="secondary" disabled={busy}
        onClick={() => change("propose", {review_id: review.id, rule_id: rule})}>Propose revision</button>
    </div> : <p>Save a False positive decision review on an incident with a matching catalog rule.</p>)}
    {revision && <>
      <label>Rule revision<select value={revision.revision} onChange={e => {setRevision(e.target.value); confirm(null);}}>
        {data.revisions.map(item => <option key={item.revision} value={item.revision}>
          {item.rule_id} · {item.revision.slice(0, 8)} · {item.active ? "Active" : item.state}
        </option>)}
      </select></label>
      <p>Review · {revision.evidence.incident} · {revision.evidence.origin}</p>
      <ul>{revision.conditions.map((item, index) => <li key={index}>{item.field} {item.op} {String(item.value)}</li>)}</ul>
      {report && <>
        <p role="status"><strong>{report.passed ? "Evaluation passed" : "Evaluation blocked approval"}</strong></p>
        <p>{report.cases} labeled cases · Correct classifications {report.baseline_correct} → {report.candidate_correct}
          {" · "}Rule matches {report.baseline_rule_matches} → {report.candidate_rule_matches}</p>
        {!!report.regressions.length && <p>Regressions · {report.regressions.join(", ")}</p>}
        {!report.evaluated_rule_cases && <p>The rule did not appear in any evaluation shortlist.</p>}
        {!!report.changes.length && <div className="table-scroll"><table>
          <thead><tr>{["Case", "Expected class", "Before", "After"].map(label => <th key={label}>{label}</th>)}</tr></thead>
          <tbody>{report.changes.map(row => <tr key={row.case}><th scope="row">{row.case}</th>
            <td>{row.expected}</td><td>{row.before}</td><td>{row.after}</td></tr>)}</tbody>
        </table></div>}
      </>}
      {pending && <button className="secondary" disabled={busy}
        onClick={() => change("evaluate", {revision: revision.revision})}>Evaluate revision</button>}
      {(canApprove || revision.active) && <>
        <label><input type="checkbox" checked={confirmation === confirmationId}
          onChange={e => confirm(e.target.checked ? confirmationId : null)} />
          {revision.active ? "Confirm rollback" : "Confirm approval"}</label>
        <button className="secondary" disabled={busy || confirmation !== confirmationId}
          onClick={() => change(revision.active ? "rollback" : "approve", {revision: revision.revision, confirm: true})}>
          {revision.active ? "Roll back revision" : "Approve revision"}</button>
      </>}
    </>}
  </section>;
}
