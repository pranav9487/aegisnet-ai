import { IncidentPlayback } from "./incident-playback.jsx";
import React, { useEffect, useState, useRef } from "react";
import { downloadApi, readApi, writeApi } from "./api.js";
import { detectorLabel, labels, scenarios as replayClasses } from "./model.js";

const scenarios = ["High latency", "Packet loss", "Healthy connection"];
function timestamp(value) {
  const date = value == null || value === "" ? null : new Date(value);
  return date && !Number.isNaN(date.valueOf()) ? date.toISOString().replace("T", " ").replace(".000Z", "Z") : "—";
}
const query = (route, values) => route + "?" + new URLSearchParams(values);

export function useResource(route, poll = 0) {
  const [revision, refresh] = useState(0);
  const [snapshot, setSnapshot] = useState({});
  useEffect(() => {
    if (!route) return;
    const request = new AbortController();
    let timer;
    async function fetchData() {
      try {
        const data = await readApi(route, request.signal);
        if (!request.signal.aborted) setSnapshot({ route, revision, data });
      } catch (error) {
        if (!request.signal.aborted) setSnapshot({ route, revision, error: error.message });
      } finally {
        if (!request.signal.aborted && poll) timer = setTimeout(fetchData, poll);
      }
    }
    fetchData();
    return () => { request.abort(); clearTimeout(timer); };
  }, [route, revision, poll]);
  return { ...(snapshot.route === route && snapshot.revision === revision ? snapshot : {}),
    reload: () => refresh(value => value + 1) };
}

export function useAction() {
  const [state, setState] = useState({});
  async function run(route, values) {
    setState({ busy: true });
    try {
      const result = await writeApi(route, values);
      setState({ result });
      return result;
    } catch (error) {
      setState({ error: error.message });
      return null;
    }
  }
  return { ...state, run };
}

function Panel({title, subtitle, children}) {
  return <section className="card"><div className="card-heading"><div>
    <h2>{title}</h2>{subtitle && <p>{subtitle}</p>}
  </div></div>{children}</section>;
}

function Status({error, busy, pending = "Checking…"}) {
  return error ? <p className="notice" role="alert">{error}</p>
    : busy ? <p className="empty" role="status">{pending}</p> : null;
}

function Select({label, value, onChange, options, disabled}) {
  return <label>{label}<select value={value} onChange={event => onChange(event.target.value)} disabled={disabled}>
    {options.map(item => {
      const [key, name] = Array.isArray(item) ? item : [item, item];
      return <option key={key} value={key}>{name}</option>;
    })}
  </select></label>;
}

function Table({heads, rows}) {
  return <div className="table-scroll"><table><thead><tr>{heads.map(head => <th key={head}>{head}</th>)}</tr></thead>
    <tbody>{rows.map((row, index) => <tr key={index}>{row.map((cell, column) => <td key={column}>{cell ?? "—"}</td>)}</tr>)}</tbody>
  </table></div>;
}

export function ActivityLog() {
  const {data, error} = useResource("activity", 5000);
  return <Panel title="Sensor and agent activity">
    <Status error={error} busy={!data} />
    {data && (data.rows.length ? <Table heads={["Time (UTC)", "Stage", "Alert", "Policy", "Details"]}
      rows={data.rows.map(row => [timestamp(row.timestamp), row.stage, row.alert_ref, row.policy_id,
        detectorLabel(row.details)])} /> : <p className="empty">No activity recorded in the recent log.</p>)}
  </Panel>;
}

export function Adaptive({mode}) {
  const [source, setSource] = useState("live");
  const [metric, setMetric] = useState("udp");
  const [showFixed, setShowFixed] = useState(true);
  const current = mode === "sample" ? "example" : source;
  const { data, error } = useResource(query("adaptive", { source: current }), current === "live" ? 5000 : 0);
  const series = data?.windows.map(window => window[metric]) ?? [];
  const fixed = data?.limits?.[metric];
  const latest = series.at(-1);
  const scale = Math.max(1, showFixed ? fixed ?? 0 : 0, ...series.flatMap(rate => [rate.count, rate.median ?? 0, rate.limit ?? 0]));
  const position = value => (100 * value / scale) + "%";
  const findings = series.map((rate, index) => ({ ...rate, index }))
    .filter(rate => !["Within limits", "Learning"].includes(rate.comparison)).slice(-10).reverse();
  return <Panel title="Adaptive anomaly detection" subtitle="One-second traffic measurements and learned limits">
    <div className="filters">
      <Select label="Baseline source" value={current} onChange={setSource} disabled={mode === "sample"}
        options={[["live", "Live sensor"], ["example", "Guided example"]]} />
      <Select label="Traffic measurement" value={metric} onChange={setMetric}
        options={[["udp", "UDP/9000 packets"], ["mac", "Distinct source MACs"]]} />
      <label className="check-option"><input type="checkbox" checked={showFixed} onChange={event => setShowFixed(event.target.checked)} /> Show fixed limit</label>
    </div>
    <Status error={error} busy={!data} />
    {data?.state === "waiting" && <p className="empty">Waiting for sensor measurements. Choose Guided example to explore the thresholds.</p>}
    {latest && <>
      <p className={data.state === "stale" ? "notice" : "empty"}>{data.state === "example" ? "Guided example · synthetic counts" : (
        (data.state === "stale" ? "Stale sensor data · last window " : "Last window ") + timestamp(data.ended_at * 1000)
      )}</p>
      <div className="metrics workflow-metrics">
        <div><span>Observed</span><strong>{latest.count}</strong></div>
        <div><span>Baseline median</span><strong>{latest.median ?? "—"}</strong></div>
        <div><span>Learned limit</span><strong>{latest.limit ?? "—"}</strong></div>
        <div><span>Fixed limit</span><strong>{fixed}</strong></div>
      </div>
      <p role="status">{latest.comparison} · {latest.samples} prior eligible windows{latest.limit === null ? " of " + data.warmup + " for warm-up" : ""}</p>
      <div className="traffic-chart" role="img" aria-label="Observed counts, baseline median, and learned limits by second">
        {showFixed && <span className="fixed-line" style={{ bottom: position(fixed) }} />}
        {series.map((rate, index) => <div className="traffic-column" key={index}
          title={`Window ${index + 1}: count ${rate.count}, median ${rate.median ?? "—"}, learned limit ${rate.limit ?? "—"}`}>
          <span className="traffic-count" style={{ height: position(rate.count) }} />
          {rate.median !== null && <span className="median-marker" style={{ bottom: position(rate.median) }} />}
          {rate.limit !== null && <span className="learned-marker" style={{ bottom: position(rate.limit) }} />}
        </div>)}
      </div>
      <p className="empty">Blue · observed count Green · median Amber · learned limit{showFixed && " Pink · fixed limit"}</p>
      {findings.length > 0 && <Table heads={["Window", "Count", "Learned", "Fixed", "Comparison"]}
        rows={findings.map(rate => [rate.index + 1, rate.count, rate.limit, fixed, rate.comparison])} />}
    </>}
  </Panel>;
}

export function Correlation({mode, openIncident}) {
  const [source, setSource] = useState("guided");
  const [window, setWindow] = useState("60");
  const [caseId, setCaseId] = useState("");
  const current = mode === "sample" ? "guided" : source;
  const { data, error } = useResource(query("correlation", {source: current, window}), current === "live" ? 5000 : 0);
  const cases = data?.cases ?? [];
  const selected = cases.find(item => item.case_id === caseId) ?? cases[0];
  return <Panel title="Multi-stage incident correlation" subtitle="Alerts that share an observed source in the configured inventory">
    <div className="filters">
      <Select label="Correlation source" value={current} onChange={setSource} disabled={mode === "sample"}
        options={[["live", "Current live feed"], ["guided", "Guided replay"]]} />
      <Select label="Correlation window" value={window} onChange={setWindow}
        options={["10", "60", "300"].map(seconds => [seconds, seconds + " seconds"])} />
    </div>
    <Status error={error} busy={!data} />
    {data && !selected && <p className="empty">No multi-stage incident in the selected window.</p>}
    {selected && <>
      <Select label="Correlated incident" value={selected.case_id} onChange={setCaseId}
        options={cases.map(item => [item.case_id, item.hostname + " · " + item.case_id])} />
      <p>{selected.severity} · {selected.stages.length} alerts over {selected.duration} s · {selected.classes.length} detector classes</p>
      <p className="empty">The source match is an investigation lead.</p>
      <Table heads={["Time", "Detector", "Severity", "Source evidence", "Destination", "ATT&CK", "Measurement", "Evidence"]}
        rows={selected.stages.map(stage => [current === "guided" ? "+" + stage.timestamp + " s" : timestamp(stage.timestamp * 1000),
          detectorLabel(stage.attack), stage.severity, stage.evidence, stage.destination, stage.technique, stage.measurement,
          <button className="row-button" onClick={() => openIncident(current === "guided" ? "fixture" : "live", stage.selection)}>{stage.ref}</button>])} />
    </>}
  </Panel>;
}

function Impact({selection, topology}) {
  const [kind, setKind] = useState("baseline");
  const [source, setSource] = useState("");
  const selected = source || topology.nodes[0]?.id || "";
  const route = kind === "proposal" && !selection || kind === "isolation" && !selected
    ? null : query("impact", {mode: kind, source: selected, ...selection});
  const {data, error} = useResource(route);
  return <Panel title="Defense impact simulator" subtitle="Projected paths through the lab topology">
    <div className="filters"><Select label="Compare with baseline" value={kind} onChange={setKind}
      options={[["baseline", "No change"], ["proposal", "Defender proposal"], ["isolation", "Test MAC isolation"]]} />
      {kind === "isolation" && <Select label="Hypothetical source" value={selected} onChange={setSource}
        options={topology.nodes.map(node => [node.id, node.hostname + (node.can_block_ip === false ? " · Protected" : "")])} />}</div>
    {route ? <Status error={error} busy={!data} /> : <p className="empty">Select an incident with evidence or select a lab node.</p>}
    {data && <>
      <p className={data.verdict === "Blocked" ? "notice" : "decision"}>{data.verdict} · {data.reason}</p>
      <p className="empty">Targeted: {data.sources.join(", ") || "None"} · Protected: {data.protected.join(", ") || "None"} · Removed links: {data.removed_edges}</p>
      {data.effects.map(effect => <p key={effect}>{effect}</p>)}
      <Table heads={["Traffic path", "Baseline", "Projected"]} rows={data.paths.map(path => [path.name, path.before, path.after])} />
    </>}
  </Panel>;
}

function downloadEvidence(review) {
  const url = URL.createObjectURL(new Blob([JSON.stringify({
    version: 1, decision: review.decision, verdict: review.verdict, reviewed_at: review.updated_at
  }, null, 2)], {type: "application/json"}));
  const link = document.createElement("a");
  link.href = url;
  link.download = "decision-evidence.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function Reviews({selection, decisions = [], defaultFeed = "live"}) {
  const [feed, setFeed] = useState(defaultFeed);
  const [id, setId] = useState("");
  const saved = useResource(query("reviews", {feed}));
  const review = useAction();
  const items = saved.data?.reviews ?? [];
  const choices = decisions.length ? decisions : items.map(row => ({...row.decision, id: row.id}));
  const selected = choices.find(row => row.id === id) ?? choices[0];
  const current = items.find(row => row.id === selected?.id);
  const selectionForSave = selection ?? {scope: feed === "live" ? "saved-live" : "saved-replay", ref: ""};
  const confirmed = review.result?.review;
  return <Panel title="AI decision review and feedback" subtitle="Analyst ratings stored in the local review history">
    <div className="filters"><Select label="Review history" value={feed} onChange={setFeed}
      options={[["live", "Live decisions"], ["replay", "Replay and simulation"]]} />
      {selected && <Select label="Decision" value={selected.id} onChange={setId}
        options={choices.map(row => [row.id, row.incident_id + " · " + row.recommendation])} />}</div>
    <Status error={saved.error || review.error} busy={!saved.data || review.busy} />
    {selected && saved.data && <form className="workflow-form" key={selected.id + (current?.updated_at ?? "")} onSubmit={async event => {
      event.preventDefault();
      const data = new FormData(event.currentTarget);
      if (await review.run("reviews", {...selectionForSave, id: selected.id, verdict: data.get("verdict"), note: data.get("note")})) saved.reload();
    }}>
      <p>{selected.recommendation} · {selected.origin === "Docker simulation" ? "In-memory simulation" : selected.origin}{selected.triage_confidence != null && ` · Confidence ${selected.triage_confidence}`}</p>
      <label>Verdict<select name="verdict" defaultValue={current?.verdict ?? "Needs review"}>
        {saved.data.verdicts.map(verdict => <option key={verdict}>{verdict}</option>)}
      </select></label>
      <label>Private note<textarea name="note" maxLength={saved.data.note_limit} defaultValue={current?.note ?? ""} /></label>
      <button className="primary" disabled={review.busy}>Save feedback</button>
      {confirmed?.id === selected.id && <p role="status">Saved locally · {confirmed.verdict}</p>}
    </form>}
    {saved.data && (items.length ? <Table heads={["Incident", "Decision", "Verdict", "Evidence"]}
      rows={items.map(row => [row.decision.incident_id, row.decision.recommendation, row.verdict,
        <button className="secondary" onClick={() => downloadEvidence(row)}>Export evidence</button>])} />
      : <p className="empty">No reviews in this feed.</p>)}
  </Panel>;
}

function IncidentReportDownload({scope, incidentRef}) {
  const [format, setFormat] = useState("pdf");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function download() {
    setBusy(true);
    setError("");
    try {
      await downloadApi(`incident-report/${scope}/${encodeURIComponent(incidentRef)}?format=${format}`,
        `incident-report.${format}`);
    } catch (failure) {
      setError(failure.message);
    } finally {
      setBusy(false);
    }
  }

  return <div className="report-download">
    <div className="filters">
      <Select label="Report format" value={format} onChange={setFormat} disabled={busy}
        options={[["pdf", "PDF"], ["json", "JSON"], ["csv", "CSV"]]} />
      <button type="button" className="secondary" disabled={busy} onClick={download}>
        {busy ? "Preparing report…" : "Download Incident Report"}
      </button>
    </div>
    <Status error={error} />
  </div>;
}

function DecisionComparison({scope, incidentRef}) {
  const [mode, setMode] = useState(null);
  const path = `decision-comparison/${scope}/${encodeURIComponent(incidentRef)}`;
  const recorded = useResource(mode === "recorded" ? path : null);
  const provider = useAction();
  const data = mode === "provider" ? provider.result : recorded.data;
  const error = mode === "provider" ? provider.error : recorded.error;
  const busy = mode === "provider" ? provider.busy : mode === "recorded" && !data && !error;

  function compareRecorded() {
    if (mode === "recorded") recorded.reload();
    else setMode("recorded");
  }

  function compareProvider() {
    setMode("provider");
    provider.run(path, {run_llm: true});
  }
  const classification = value => value ? labels[value] ?? value : null;
  return <Panel title="Explainable AI Decision Comparison"
    subtitle="Compare recorded triage, a dry-run response, and local rule retrieval for the same observation.">
    <div className="filters">
      <button type="button" className="secondary" disabled={busy} onClick={compareRecorded}>Compare decisions</button>
      <button type="button" className="secondary" disabled={busy} onClick={compareProvider}>Run LLM triage</button>
    </div>
    <p className="empty">Run LLM triage sends the protocol and numeric observations to the configured provider.</p>
    <Status error={error} busy={busy} pending="Comparing decisions…" />
    {data && <>
      <p>{data.incident_id} · {data.metric} · {data.value ?? "Unavailable"}</p>
      <Table heads={["Method", "Source", "Classification", "Response or catalog guidance", "Model confidence", "Evidence", "Rule IDs"]}
        rows={data.methods.map(row => [row.method, row.source, classification(row.classification), row.response,
          row.confidence == null ? null : new Intl.NumberFormat(undefined, {style: "percent"}).format(row.confidence),
          row.explanation, row.rule_ids.join(", ") || null])} />
      <h3>Classification agreement</h3>
      {data.class_comparisons.length ? <ul>{data.class_comparisons.map(pair =>
        <li key={pair.left + pair.right}>{pair.left} and {pair.right} · {pair.result}</li>
      )}</ul> : <p className="empty">At least two methods need a classification to compare.</p>}
      {data.sera_shortlist.length > 0 && <>
        <h3>SERA-IDS shortlist</h3>
        <p className="empty">{data.sera_pool_size} indexed candidates · {data.sera_shortlist.length} shortlisted</p>
        <Table heads={["Rule", "Class", "Predicates", "Conditions and observations", "Catalog guidance"]}
          rows={data.sera_shortlist.map(rule => [rule.id, classification(rule.class), rule.retained ? "Passed" : "Failed",
            rule.conditions, rule.guidance])} />
      </>}
    </>}
  </Panel>;
}

function CounterfactualAnalysis({scope, incidentRef}) {
  const [requested, request] = useState(false);
  const route = requested ? `counterfactual/${scope}/${encodeURIComponent(incidentRef)}` : null;
  const {data, error, reload} = useResource(route);
  const responses = data?.responses ?? [];
  const possiblePaths = responses[0]?.paths ?? [];
  const busy = requested && !data && !error;
  return <Panel title="Counterfactual AI Decision Analysis"
    subtitle="Compare defensive responses against the same saved incident using the lab topology.">
    <button type="button" className="secondary" disabled={busy} onClick={() => requested ? reload() : request(true)}>
      Compare responses
    </button>
    <Status error={error} busy={busy} pending="Comparing saved responses…" />
    {data && <>
      <p>{data.incident_id} · {data.source} · {data.outcome_basis}</p>
      <p>{data.recommendation}</p>
      <Table heads={["Response", "Safety", "Projected effect", "Actions", "Evidence"]}
        rows={responses.map(row => [row.name, row.safety, row.effect, row.actions.join(" · ") || "—", row.reason])} />
      <details>
        <summary>Compare projected paths</summary>
        {possiblePaths.length ? <Table heads={["Service path", ...responses.map(row => row.name)]}
          rows={possiblePaths.map(path => [path.name, ...responses.map(row =>
            row.paths.find(item => item.name === path.name)?.after ?? "—")])} />
          : <p>The baseline topology has no modeled paths for this comparison.</p>}
      </details>
      <p className="empty">Saved inputs have no recorded containment or recovery outcome. All paths shown here are projections.</p>
    </>}
  </Panel>;
}

function AuditSeal({path, seal}) {
  const [file, setFile] = useState(null);
  const [fileError, setFileError] = useState("");
  const verification = useAction();
  const route = `${path}/${seal.audit_id}`;

  async function download(format) {
    setFileError("");
    try {
      await downloadApi(`${route}?format=${format}`, `forensic-${format}-${seal.audit_id}.json`);
    } catch (error) {
      setFileError(error.message);
    }
  }

  async function verify(event) {
    event.preventDefault();
    setFileError("");
    try {
      if (file && file.size > 2048) throw new Error("Choose a checkpoint JSON file up to 2 KB.");
      await verification.run(`${route}/verify`, {checkpoint: file ? await file.text() : null});
    } catch (error) {
      setFileError(error.message);
    }
  }

  const result = verification.result;
  return <>
    <p>{seal.incident} · {seal.origin} · {seal.record_count} sealed records</p>
    <div className="filters">
      <button type="button" className="secondary" onClick={() => download("bundle")}>Download audit bundle</button>
      <button type="button" className="secondary" onClick={() => download("checkpoint")}>Download checkpoint</button>
    </div>
    <form className="filters" onSubmit={verify}>
      <label>Previously saved checkpoint (optional)
        <input type="file" accept=".json,application/json" onChange={event => setFile(event.target.files[0] ?? null)} />
      </label>
      <button type="submit" className="secondary" disabled={verification.busy}>Verify audit trail</button>
    </form>
    <Status error={fileError || verification.error} busy={verification.busy} pending="Verifying the audit trail…" />
    {result && <p className={result.valid ? "decision" : "notice"} role={result.valid ? "status" : "alert"}>
      {result.valid ? "" : "Integrity check failed. "}{result.message}
      {" · "}{result.basis} · {result.checked} of {result.records} records checked
      {result.failed_at != null && ` · Record ${result.failed_at}`}
    </p>}
    <p className="empty">A stored checkpoint is a local consistency check. A separately kept checkpoint provides independent evidence.</p>
  </>;
}

function ForensicAudit({scope, incidentRef}) {
  const path = `incident-audit/${scope}/${encodeURIComponent(incidentRef)}`;
  const history = useResource(path);
  const action = useAction();
  const [selected, select] = useState("");
  const seals = history.data?.seals ?? [];
  const chosen = seals.find(row => row.audit_id === selected) ?? seals[0];

  async function seal() {
    const result = await action.run(path, {});
    if (result) {
      select(result.seal.audit_id);
      history.reload();
    }
  }

  return <Panel title="Tamper-Evident Forensic Audit Trail"
    subtitle="Seal a redacted incident snapshot. Keep its checkpoint in a separate trusted location to verify the archive later.">
    <button className="secondary" type="button" disabled={action.busy} onClick={seal}>Seal incident evidence</button>
    <Status error={history.error || action.error} busy={action.busy} pending="Sealing incident evidence…" />
    {chosen ? <>
      <Select label="Audit seal" value={chosen.audit_id} onChange={select}
        options={seals.map(item => [item.audit_id, `${timestamp(item.sealed_at)} · ${item.audit_id.slice(0, 8)}`])} />
      <AuditSeal key={chosen.audit_id} path={path} seal={chosen} />
    </> : history.data && <p className="empty">This incident has no sealed evidence yet.</p>}
  </Panel>;
}

export function Investigation({scope, incidentRef, topology}) {
  const path = scope && incidentRef ? `investigation/${scope}/${encodeURIComponent(incidentRef)}` : null;
  const {data, error} = useResource(path);
  const selection = path ? {scope, ref: incidentRef} : null;
  return <div className="stack">
    <Panel title="Incident evidence and recovery">
      {path ? <Status error={error} busy={!data} /> : <p className="empty">Open an incident or a saved replay to load recorded evidence.</p>}
      {data && <>
        <IncidentReportDownload key={path} scope={scope} incidentRef={incidentRef} />
        {data.preview && <p className="decision">Dry run · {data.preview.status} · {data.preview.reason}</p>}
        {data.rules.length ? <Table heads={["Rule", "Conditions met", "Rule guidance"]}
          rows={data.rules.map(rule => [rule.Rule, rule["Conditions met"], rule["Rule guidance"]])} />
          : <p className="empty">No catalog rules matched.</p>}
        {data.events.length ? <Table heads={["Stage", "Time (UTC)", "Policy", "Evidence"]}
          rows={data.events.map(event => [event.stage, timestamp(event.timestamp), event.policy_id,
            [event.details, ...event.rule_ids].filter(Boolean).join(" · ")])} />
          : <p className="empty">No linked backend outcomes in this feed.</p>}
      </>}
    </Panel>
    {data?.playback && <IncidentPlayback key={path} playback={data.playback} />}
    {data && <ForensicAudit key={path} scope={scope} incidentRef={incidentRef} />}
    {data && <DecisionComparison key={path} scope={scope} incidentRef={incidentRef} />}
    {data && (scope === "fixture" || scope === "simulation") &&
      <CounterfactualAnalysis key={path} scope={scope} incidentRef={incidentRef} />}
    <Impact selection={selection} topology={topology} />
    {data && <Reviews key={path} selection={selection} decisions={data.decisions} defaultFeed={scope === "live" ? "live" : "replay"} />}
  </div>;
}

export function Recovery() {
  const [scenario, setScenario] = useState(scenarios[0]);
  const [repeatScenario, setRepeatScenario] = useState(scenarios[0]);
  const demo = useAction();
  const repeat = useAction();
  const history = useResource("failure-history");
  const result = demo.result;
  const rows = result ? [["Baseline", result.baseline], ["Post-policy", result.post_policy],
    ["Follow-up", result.follow_up]].filter(([, check]) => check).map(([label, check]) =>
      [label, check.passed ? "Passed" : "Failed", check.latency_ms, check.icmp_ok ? "Passed" : "Failed", check.http_ok ? "Passed" : "Failed"]) : [];
  return <div className="stack">
    <Panel title="Recovery and rollback demo" subtitle="Synthetic probes with an in-memory policy">
      <div className="filters"><Select label="Post-policy probe" value={scenario} onChange={setScenario} options={scenarios} />
        <button className="secondary" disabled={demo.busy} onClick={async () => {
          if (await demo.run("recovery-demo", {scenario})) history.reload();
        }}>Run recovery demo</button></div>
      <Status error={demo.error} busy={demo.busy} />
      {result && <>
        <p className="decision">{result.scenario} · {result.policy_active ? "Demo policy kept" : "Demo policy rolled back"}{result.follow_up?.passed && " · Simulated service health restored"}</p>
        <Table heads={["Stage", "Outcome", "Latency (ms)", "ICMP", "HTTP"]} rows={rows} />
      </>}
    </Panel>
    <Panel title="Failure history" subtitle="Repeat a case to compare against a previous demo rollback">
      <div className="filters"><Select label="Case to repeat" value={repeatScenario} onChange={setRepeatScenario} options={scenarios} />
        <button className="secondary" disabled={repeat.busy} onClick={() => repeat.run("repeat-case", {scenario: repeatScenario})}>Run repeat case</button></div>
      <Status error={history.error || repeat.error} busy={!history.data || repeat.busy} />
      {repeat.result && <p className="decision">{repeat.result.scenario} · {repeat.result.match
        ? `MONITOR_ONLY recommended · ${repeat.result.match.failure_id} · ${repeat.result.match.reason}`
        : "No matching rollback"}</p>}
      {history.data && (history.data.failures.length ? <Table heads={["Failure", "Scenario", "Probe evidence", "Follow-up", "Recorded"]}
        rows={history.data.failures.map(row => [row.failure_id, row.scenario, row.reason, row.recovery_passed ? "Passed" : "Unconfirmed", timestamp(row.recorded_at)])} />
        : <p className="empty">No failures recorded. Try High latency or Packet loss.</p>)}
    </Panel>
  </div>;
}

function EspEvidence({data}) {
  if (!data) return null;
  return <>
    <p className="decision">HTTP {data.http_status} · {data.latency_ms.toFixed(2)} ms · {timestamp(data.observed_at)}</p>
    {data.rows.length ? <Table heads={["Direction", "SPI", "Mode", "Packets before → after", "Bytes before → after", "Packets Δ", "Bytes Δ"]}
      rows={data.rows.map(row => [row.direction, row.spi, row.mode, `${row.before?.packets ?? "—"} → ${row.after?.packets ?? "—"}`,
        `${row.before?.bytes ?? "—"} → ${row.after?.bytes ?? "—"}`, row.delta?.packets, row.delta?.bytes])} />
      : <p className="empty">No ESP associations observed for the lab pair.</p>}
    {data.advancing > 0 && <p className="empty">ESP packet and byte counters increased in {data.advancing === 2 ? "both directions" : "one direction"} during the request.</p>}
  </>;
}

export function Tunnel({mode}) {
  const [watch, setWatch] = useState(false);
  const [tunnel, setTunnel] = useState({});
  const [confirmation, setConfirmation] = useState("");
  const evidence = useAction();
  const token = useRef(null);
  const busy = useRef(false);
  const live = mode === "live";
  async function action(kind, confirm) {
    if (busy.current) return;
    busy.current = true;
    setTunnel(previous => ({...previous, busy: true, error: null}));
    try {
      const result = await writeApi("tunnel", {action: kind, token: token.current, confirm});
      token.current = result.token;
      setTunnel(result);
    } catch (error) {
      setTunnel(previous => ({...previous, busy: false, error: error.message}));
    } finally {
      busy.current = false;
    }
  }
  useEffect(() => {
    if (!live || !watch) return;
    action("poll");
    const timer = setInterval(() => action("poll"), 10000);
    return () => {
      clearInterval(timer);
      if (token.current) writeApi("tunnel", {action: "disarm", token: token.current}).catch(() => {});
    };
  }, [live, watch]);
  return <div className="stack">
    <Panel title="Tunnel health and self-healing" subtitle="Checks the managed Docker IPsec link between victim-client and target-server">
      {!live ? <p className="empty">Select Live lab to check or repair the tunnel.</p> : <>
        <div className="filters">
          <button className="secondary" disabled={tunnel.busy} onClick={() => action("check")}>Check tunnel now</button>
          <label className="check-option"><input type="checkbox" checked={watch} onChange={event => {
            setWatch(event.target.checked);
            setConfirmation("");
            if (!event.target.checked) setTunnel(previous => ({...previous, armed: false}));
          }}/> Monitor every 10 seconds</label>
          {tunnel.status === "Incomplete" && <button className="secondary" disabled={tunnel.busy} onClick={() => setConfirmation("repair")}>Restore and verify</button>}
          {watch && (tunnel.armed
            ? <button className="secondary" disabled={tunnel.busy} onClick={() => action("disarm")}>Cancel automatic repair</button>
            : <button className="secondary" disabled={tunnel.busy || !tunnel.token} onClick={() => setConfirmation("arm")}>Arm one automatic repair</button>)}
        </div>
        {confirmation && <div className="decision">
          <p>{confirmation === "arm" ? "Allow one repair after two checks confirm missing entries at least 10 seconds apart?"
            : "Restore the missing managed IPsec configuration and verify the link?"}</p>
          <button className="secondary" disabled={tunnel.busy} onClick={() => { action(confirmation, true); setConfirmation(""); }}>Confirm</button>{" "}
          <button className="secondary" onClick={() => setConfirmation("")}>Cancel</button>
        </div>}
        <Status error={tunnel.error} busy={tunnel.busy} />
        {watch && tunnel.armed && <p className="notice" role="status">{tunnel.confirming ? "Missing entries detected. Waiting for confirmation." : "One automatic repair armed."}</p>}
        {tunnel.status && <p className="decision">{tunnel.status} · {tunnel.detail}</p>}
        {tunnel.checked && <p className="empty">Checked {timestamp(tunnel.checked)} · Repairs this session: {tunnel.attempts}</p>}
        {tunnel.repair && <p className="empty">Last {tunnel.repair.mode} recovery · {tunnel.repair.outcome} · {(tunnel.repair.elapsed_ms / 1000).toFixed(2)} s</p>}
        <EspEvidence data={tunnel.evidence} />
      </>}
    </Panel>
    <Panel title="IPsec evidence" subtitle="Client HTTP request and target-side ESP counters">
      <button className="secondary" disabled={!live || evidence.busy} onClick={() => evidence.run("ipsec-evidence", {})}>Check client request</button>
      {live && <><Status error={evidence.error} busy={evidence.busy} /><EspEvidence data={evidence.result} /></>}
    </Panel>
  </div>;
}

function DefenseConfidence({confidence}) {
  if (!confidence) return <p className="empty">This run predates evidence scoring.</p>;
  const {automatic, approval, monitor} = confidence.thresholds;
  return <section className="stack">
    <h3>Autonomous defense confidence</h3>
    <p><strong>Evidence score {confidence.score}/100</strong> · {confidence.band}</p>
    <p>{automatic}+ automatic simulation eligible · {approval}–{automatic - 1} approval ·
      {" "}{monitor}–{approval - 1} increase monitoring · Below {monitor} record and reassess.</p>
    <p className="empty">This heuristic score has no probability calibration. Policy and impact checks still apply.</p>
    <Table heads={["Factor", "Points", "Evidence"]} rows={confidence.factors.map(row =>
      [row.label, row.points + "/" + row.maximum, row.evidence])} />
  </section>;
}

export function DefenseWorkflow() {
  const [source, setSource] = useState("example");
  const [mode, setMode] = useState("monitor");
  const [example, setExample] = useState("DNS_SPOOF_MITM");
  const [incident, setIncident] = useState("");
  const [probe, setProbe] = useState("Healthy connection");
  const [selection, setSelection] = useState(null);
  const history = useResource("defense-workflows");
  const feed = useResource(source === "live" ? "incidents" : null, 10000);
  const action = useAction();
  const active = action.result?.run?.id === selection ? action.result.run
    : history.data?.runs.find(run => run.id === selection);
  const recordedAlerts = feed.data?.alerts ?? [];
  const recordedRef = recordedAlerts.some(alert => alert.id === incident) ? incident : recordedAlerts[0]?.id;
  const modeOptions = [["monitor", "Monitor Only"], ["assisted", "Assisted"], ["autonomous", "Autonomous"]];
  const modeLabel = value => modeOptions.find(([key]) => key === value)?.[1];
  const live = source === "live";

  async function runWorkflow(route, parameters) {
    const result = await action.run(route, parameters);
    if (result) setSelection(result.run.id);
    history.reload();
  }

  function submit(event) {
    event.preventDefault();
    runWorkflow("defense-workflows", {
      scope: live ? "live" : replayClasses.includes(example) ? "fixture" : "simulation",
      ref: live ? recordedRef : example,
      mode: live ? "monitor" : mode,
      scenario: probe
    });
  }

  return <div className="stack">
    <Panel title="Start a workflow" subtitle="Recorded lab alerts are read-only. Saved examples use dry-run plans and synthetic probes.">
      <form onSubmit={submit}>
        <div className="filters">
          <Select label="Alert source" value={source} onChange={setSource} disabled={action.busy}
            options={[["example", "Saved examples"], ["live", "Recorded lab alerts"]]} />
          {live ? <Select label="Recorded alert" value={recordedRef ?? ""} onChange={setIncident}
            options={recordedAlerts.length ? recordedAlerts.map(alert => [alert.id,
              `${labels[alert.attack_class] ?? alert.attack_class} · ${alert.id}`]) : [["", "No alerts available"]]}
            disabled={action.busy || !recordedRef} />
            : <Select label="Example" value={example} onChange={setExample} disabled={action.busy}
              options={Object.entries(labels)} />}
          <Select label="Workflow mode" value={live ? "monitor" : mode} onChange={setMode}
            options={live ? modeOptions.slice(0, 1) : modeOptions} disabled={action.busy || live} />
          {!live && mode !== "monitor" && <Select label="Post-policy probe" value={probe} onChange={setProbe}
            options={["Healthy connection", "High latency", "Packet loss"]} disabled={action.busy} />}
        </div>
        <button className="primary" disabled={action.busy || (live && !recordedRef)}>Run workflow</button>
      </form>
      {live && <Status error={feed.error} />}
      <Status {...action} pending="Evaluating workflow…" />
    </Panel>

    {active && <Panel title="Workflow evidence" subtitle={`${active.alert_id} · ${modeLabel(active.mode)}`}>
      <p className="notice" role="status"><strong>{active.status}</strong>
        {" · "}{active.scope === "live" ? "Recorded evidence" : "Dry run and simulation"}</p>
      {active.technique && <p>MITRE ATT&CK {active.technique}</p>}
      {active.actions.length > 0 && <p>Proposed actions · {active.actions.map(action => action.replaceAll("_", " ")).join(", ")}</p>}
      <DefenseConfidence confidence={active.confidence} />
      <Table heads={["Stage", "Outcome", "Evidence"]}
        rows={active.stages.map(stage => [stage.name, stage.outcome, stage.detail || "—"])} />
      {active.impact && <details>
        <summary>Projected service paths</summary>
        <Table heads={["Path", "Before", "After"]} rows={active.impact.paths.map(path => [path.name, path.before, path.after])} />
      </details>}
      {active.rules.length > 0 && <details>
        <summary>Matched rules ({active.rules.length})</summary>
        <Table heads={["Rule", "Conditions met", "Guidance"]}
          rows={active.rules.map(rule => [rule.Rule, rule["Conditions met"], rule["Rule guidance"]])} />
      </details>}
      {active.status === "Awaiting approval" && <div className="filters">
        <button className="primary" disabled={action.busy} onClick={() =>
          runWorkflow(`defense-workflows/${active.id}/decision`, {decision: "approve", confirm: true})}>
          Approve simulation
        </button>
        <button className="secondary" disabled={action.busy} onClick={() =>
          runWorkflow(`defense-workflows/${active.id}/decision`, {decision: "reject"})}>Decline</button>
      </div>}
    </Panel>}

    <Panel title="Recent workflow runs">
      <Status error={history.error} />
      {history.data?.runs.length ? <Table heads={["Started", "Alert source", "Alert class", "Mode", "Outcome"]}
        rows={history.data.runs.map(run => [timestamp(run.started_at), run.scope === "live" ? "Recorded lab" : "Saved example",
          labels[run.attack_class] ?? run.attack_class, modeLabel(run.mode),
          <button className="secondary" aria-pressed={selection === run.id} disabled={action.busy} onClick={() => setSelection(run.id)}>{run.status}</button>])}
        /> : !history.error && <p className="empty">{history.data ? "Run a workflow to save its evidence here." : "Loading workflow history…"}</p>}
    </Panel>
  </div>;
}

export function AblationDetails() {
  const report = useResource("ablation");
  const [metric, setMetric] = useState("guarded_response_correct");
  const [caseClass, setClass] = useState("");
  const [caseId, setCase] = useState("");
  const data = report.data;
  const metricOptions = [
    ["shortlist_class_hits", "Correct class in shortlist"], ["compatible_rule_hits", "Predicate-compatible match"],
    ["classification_correct", "Correct top-1 classification"], ["proposed_response_correct", "Correct proposal"],
    ["guarded_response_correct", "Correct response after safety checks"], ["p50", "p50 latency (ms)"], ["p95", "p95 latency (ms)"]
  ];
  const cls = caseClass || Object.keys(data?.case_class_counts ?? {})[0];
  const cases = data?.methods.rule_only.cases.filter(row => row.expected_class === cls) ?? [];
  const selected = cases.find(row => row.case_id === caseId) ?? cases[0];
  const methods = data ? Object.entries(data.methods) : [];
  const names = { rule_only: "Rule-only", vector_top_k: "Vector top-k", diverse_symbolic: "SERA-IDS" };
  return <Panel title="Compare SERA-IDS by class and case">
    <button className="secondary" onClick={report.reload}>Reload ablation report</button>
    <Status error={report.error} busy={!data} />
    {data && <>
      <div className="filters">
        <Select label="Comparison metric" value={metric} onChange={setMetric} options={metricOptions} />
        <Select label="Evaluation class" value={cls} onChange={setClass}
          options={Object.keys(data.case_class_counts).map(key => [key, key === "BENIGN_SPIKE" ? "Benign traffic" : detectorLabel(key)])} />
        <Select label="Evaluation case" value={selected?.case_id ?? ""} onChange={setCase}
          options={cases.map(row => row.case_id)} />
      </div>
      <p className="empty">{data.case_count} shared cases · {data.rule_count} rules · {data.evaluation_scope}</p>
      <Table heads={["Method", "Comparison metric", "Class precision (%)", "Class recall (%)", "Class guarded responses"]}
        rows={methods.map(([name, {summary}]) => [names[name], summary.decision_latency_ms[metric]?.toFixed(3) ?? summary[metric],
          summary.per_class[cls].precision_pct, summary.per_class[cls].recall_pct, summary.per_class[cls].guarded_response_correct])} />
      {selected && <>
        <p>Expected response · {selected.expected_response}</p>
        <Table heads={["Method", "Predicted class", "Proposed", "Guarded response", "Guard rejection", "Retained rules"]}
          rows={methods.map(([name, method]) => {
            const row = method.cases.find(item => item.case_id === selected.case_id);
            return [names[name], detectorLabel(row.predicted_class), row.proposed, row.response, row.blocked_by, row.retained_rule_ids.join(", ")];
          })} />
      </>}
    </>}
  </Panel>;
}
