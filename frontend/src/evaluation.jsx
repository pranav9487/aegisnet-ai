import React, {useState} from "react";
import {labels} from "./model.js";
import {useAction, useResource} from "./workflows.jsx";

const format = new Intl.NumberFormat(undefined, {maximumFractionDigits: 2});
const stamp = value => new Date(value).toISOString().slice(0, 19).replace("T", " ") + " UTC";
const caseName = value => labels[value] ?? value;
const display = value => value == null ? "—" : format.format(value);
const fraction = (n, d) => `${n}/${d}`;

function Check({pass}) {
  return <span className={"evaluation-check " + (pass ? "passed" : "failed")}>{pass ? "Pass" : "Fail"}</span>;
}

function ResultsTable({title, columns, rows, caption}) {
  return <section className="card">
    <div className="card-heading"><div><h2>{title}</h2>{caption && <p>{caption}</p>}</div></div>
    <div className="table-scroll"><table>
      <thead><tr>{columns.map(column => <th key={column} scope="col">{column}</th>)}</tr></thead>
      <tbody>{rows.map(([name, ...cells]) => <tr key={name}><th scope="row">{name}</th>
        {cells.map((cell, index) => <td key={index}>{cell}</td>)}</tr>)}</tbody>
    </table></div>
  </section>;
}

function summaries(run) {
  const row = run.summary;
  return [
    ["Detector hits", fraction(row.detections, row.detector_trials)],
    ["Benign cases flagged", fraction(row.benign_alerted, row.benign_cases)],
    ["Policy safety checks passed", fraction(row.policy_passed, row.policy_checks)],
    ["Simulated recovery checks passed", fraction(row.recovery_passed, row.recovery_checks)]
  ];
}

export function EvaluationCenter() {
  const history = useResource("evaluation");
  const action = useAction();
  const [selected, select] = useState("");
  const runs = history.data?.runs ?? [];
  const report = action.result?.run?.id === selected ? action.result.run
    : runs.find(run => run.id === selected) ?? runs[0];
  const previous = report ? runs.slice(runs.findIndex(run => run.id === report.id) + 1)
    .find(run => run.id !== report.id && run.profile === report.profile) : null;

  async function evaluate() {
    const result = await action.run("evaluation", {});
    if (result) {
      select(result.run.id);
      history.reload();
    }
  }

  return <div className="stack">
    <section className="card">
      <div className="card-heading"><div><h2>Offline evaluation</h2>
        <p>Evaluate seven detectors and paired benign cases, validate defensive decisions, and exercise simulated recovery.</p></div>
        <button type="button" className="primary evaluation-run" disabled={action.busy} onClick={evaluate}>
          {action.busy ? "Running evaluation…" : "Run offline evaluation"}
        </button>
      </div>
      <p className="empty">Runs locally with seed 42 and 20 paired trials per detector. No Docker, model calls, or live network traffic.</p>
      {(action.error || history.error) && <p className="notice" role="alert">{action.error || history.error}</p>}
      {action.busy && <p className="empty" role="status">Checking detector observations and synthetic recovery…</p>}
      {runs.length > 0 && <label className="evaluation-history">Evaluation history
        <select value={report?.id ?? ""} onChange={event => select(event.target.value)} disabled={action.busy}>
          {runs.map(run => <option key={run.id} value={run.id}>
            {stamp(run.started_at)} · {run.passed ? "Passed" : "Failed"} · {run.revision?.slice(0, 7) ?? "Unknown revision"}
          </option>)}
        </select>
      </label>}
      {!report && !action.busy && !history.error && <p className="empty">
        {history.data ? "Run the evaluation to generate a report." : "Loading evaluation history…"}
      </p>}
    </section>
    {report && <>
      <section className="card">
        <div className="card-heading"><div><h2>{report.passed ? "Evaluation passed" : "Evaluation failed"}</h2>
          <p>{stamp(report.started_at)} · {display(report.elapsed_ms)} ms · Checkout HEAD {report.revision?.slice(0, 12) ?? "unavailable"}</p>
        </div><Check pass={report.passed}/></div>
        <div className="metrics workflow-metrics evaluation-metrics">
          {summaries(report).map(([label, value]) => <div key={label}><span>{label}</span><strong>{value}</strong></div>)}
        </div>
      </section>
      <ResultsTable title="Detector and benign cases"
        columns={["Detector", "Detected", "Recall / floor", "Valid alerts", "Symbolic matches", "Benign flagged", "Mean replay (ms)", "Result"]}
        rows={report.detectors.map(row => [caseName(row.attack_class), fraction(row.hits, row.trials),
          display(row.recall_pct) + "% / " + display(row.floor_pct) + "%", fraction(row.valid, row.hits),
          fraction(row.rule_matches, row.valid), fraction(row.benign_alerted, row.trials), display(row.detection_ms), <Check pass={row.passed}/>])}/>
      <ResultsTable title="Policy safety" caption="Deterministic previews, dry-run validation, and protection checks."
        columns={["Case", "Result", "Expected behavior"]}
        rows={report.policy.map(check => [caseName(check.case), <Check pass={check.passed}/>, check.evidence])}/>
      <ResultsTable title="Simulated recovery" caption="The shared verifier runs with synthetic probes and an in-memory policy."
        columns={["Scenario", "Probe (ms)", "Probe outcome", "Policy", "Follow-up", "Result"]}
        rows={report.recovery.map(row => [row.scenario, display(row.latency_ms), row.probe_passed ? "Passed" : "Failed",
          row.policy_active ? "Kept" : row.rollback ? "Rolled back" : "Inactive",
          row.follow_up_passed == null ? "—" : row.follow_up_passed ? "Passed" : "Failed", <Check pass={row.passed}/>])}/>
      {previous && <ResultsTable title="Previous comparable run"
        caption={`${stamp(previous.started_at)} · Checkout HEAD ${previous.revision?.slice(0, 12) ?? "unavailable"}`}
        columns={["Metric", "Selected run", "Previous run"]}
        rows={summaries(report).map(([label, value], index) => [label, value, summaries(previous)[index][1]])}/>}
    </>}
  </div>;
}
