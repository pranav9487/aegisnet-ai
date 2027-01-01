import React, { useState } from "react";
import { detectorLabel, labels, samples, sampleTopology, sampleResults, scenarios } from "./model.js";
import { NetworkTopology } from "./network-risk.jsx";
import { SecurityAnalytics } from "./analytics.jsx";
import { SeraKnowledge } from "./sera-knowledge.jsx";
import { EvaluationCenter } from "./evaluation.jsx";

import { AblationDetails, ActivityLog, Adaptive, Correlation, DefenseWorkflow, Investigation, Recovery, Reviews, Tunnel } from "./workflows.jsx";

const simulations = ["ARP_POISON_MITM", "TCP_SESSION_HIJACK"];

const pages = [
  ["Overview", "▦"], ["Incidents", "◎"], ["Topology", "⌘"],
  ["Benchmarks", "▥"], ["Analytics", "▤"], ["Evaluation Center", "▣"], ["Saved Replay", "▷"], ["Adaptive", "≈"],
  ["Correlation", "↔"], ["Decision Reviews", "✓"], ["SERA-IDS Knowledge Base", "▦"], ["Defense Workflow", "⛨"], ["Recovery", "↺"], ["Tunnel", "⇄"]
];

function utc(value) {
  if (!value) return "—";
  const time = new Date(value);
  return Number.isNaN(time.valueOf()) ? "—" : time.toLocaleString("en-GB", {
    timeZone: "UTC", day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", hour12: false
  });
}

function Tag({ value }) {
  return <span className={"tag " + (value === "CRITICAL" || value === "HIGH" ? "high" : value === "MEDIUM" ? "medium" : "muted")}>{value}</span>;
}

function Card({title, subtitle, action, children, className = ""}) {
  return <section className={"card " + className}>
    <div className="card-heading"><div><h2>{title}</h2>{subtitle && <p>{subtitle}</p>}</div>{action}</div>
    {children}
  </section>;
}

function Evidence({ incident }) {
  if (!incident) return <p className="empty">Select an alert to see its detector evidence.</p>;
  return <>
    <div className="evidence-title"><span>{incident.id}</span><Tag value={incident.severity} /></div>
    <h3>{detectorLabel(incident.attack_class)}</h3>
    <div className="measurement"><strong>{incident.metric_value ?? "—"}</strong><span>{incident.metric_name}</span></div>
    <dl className="details">
      <div><dt>Observed source</dt><dd>{incident.source ?? "Unattributed"}</dd></div>
      <div><dt>ATT&CK technique</dt><dd>{incident.technique}</dd></div>
      <div><dt>Observed at</dt><dd>{utc(incident.timestamp)} UTC</dd></div>
    </dl>
  </>;
}

function IncidentTable({alerts, selected, select}) {
  if (!alerts.length) return <p className="empty">No alerts match this view.</p>;
  return <div className="table-scroll"><table>
    <thead><tr><th>Detector</th><th>Severity</th><th>Observed source</th><th>Time (UTC)</th></tr></thead>
    <tbody>{alerts.map((alert) => <tr key={alert.id} className={selected?.id === alert.id ? "selected" : ""}>
      <td><button type="button" className="row-button" onClick={() => select(alert.id)} aria-pressed={selected?.id === alert.id}>{detectorLabel(alert.attack_class)}</button><small>{alert.id}</small></td>
      <td><Tag value={alert.severity} /></td><td>{alert.source ?? "Unattributed"}</td><td>{utc(alert.timestamp)}</td>
    </tr>)}</tbody>
  </table></div>;
}

function Activity({alerts}) {
  const counts = Object.keys(labels).map(key => ({label: labels[key], count: alerts.filter(item => item.attack_class === key).length}));
  const max = Math.max(1, ...counts.map(item => item.count));
  return <div className="activity">{counts.map(({label, count}) => <div key={label} className="activity-row">
    <span>{label}</span><span className="track"><span style={{width: (100 * count / max) + "%"}} /></span><strong>{count}</strong>
  </div>)}</div>;
}

function Benchmarks({results}) {
  return <div className="stack">
    <Card title="Detector recall" subtitle="Offline trials on saved detector inputs and benign controls">
      {results.detectors.length ? <div className="table-scroll"><table>
        <thead><tr><th>Detector</th><th>Detected / trials</th><th>Recall</th><th>Mean replay detection</th></tr></thead>
        <tbody>{results.detectors.map(d => <tr key={d.attack_class}><td>{detectorLabel(d.attack_class)}</td>
          <td>{d.hits} / {d.trials}</td><td>{d.recall_pct}%</td><td>{Number(d.replay_mttd_ms).toFixed(3)} ms</td>
        </tr>)}</tbody>
      </table></div> : <p className="empty">Detector benchmark report is unavailable.</p>}
    </Card>
    <Card title="SERA-IDS ablation" subtitle="Correct responses after safety checks on the same offline cases">
      {results.ablation ? <div className="activity">{results.ablation.methods.map(method => <div key={method.name} className="activity-row">
        <span>{method.name}</span><span className="track"><span style={{width: (100 * method.correct / results.ablation.case_count) + "%"}} /></span>
        <strong>{method.correct} / {results.ablation.case_count}</strong>
      </div>)}</div> : <p className="empty">SERA-IDS ablation report is unavailable.</p>}
    </Card>
  </div>;
}

export function Dashboard({
  alerts = samples, topology = sampleTopology, results = sampleResults, mode = "sample",
  connection = "Sample data", feedMessage = "", selectMode, refresh, runReplay
}) {
  const [page, setPage] = useState("Overview");
  const [detector, setDetector] = useState("");
  const [severity, setSeverity] = useState("");
  const [selectedId, setSelectedId] = useState(null);
  const [scenario, setScenario] = useState(scenarios[0]);
  const [replay, setReplay] = useState(null);
  const [replayError, setReplayError] = useState("");
  const [running, setRunning] = useState(false);
  const visible = alerts.filter(alert => (!detector || alert.attack_class === detector) && (!severity || alert.severity === severity));
  const selected = visible.find(alert => alert.id === selectedId) ?? visible[0];
  const urgent = alerts.filter(alert => ["HIGH", "CRITICAL"].includes(alert.severity)).length;
  const subtitle = {
    Overview: "Review recent detector observations and open the evidence behind each alert.",
    Incidents: "Filter recent observations by detector and severity.",
    Topology: "Watch lab devices, verified IPsec, and recent security evidence.",
    Benchmarks: "Compare offline detector recall and response accuracy.",
    Analytics: "Review live performance, offline benchmarks, and simulated outcomes.",
    "Evaluation Center": "Check detector coverage, policy safety, and simulated recovery in one offline run.",
     "Saved Replay": "Inspect detector observations and their dry-run responses.",
    Adaptive: "Compare live or example traffic with learned limits.",
    Correlation: "Investigate alerts that share an observed source.",
    "Decision Reviews": "Read and export recorded analyst feedback.",
    "SERA-IDS Knowledge Base": "Evaluate and manage revisions proposed from analyst feedback.",
    "Defense Workflow": "Follow an alert from triage through policy checks, authorization, and recovery.",
    Recovery: "See when the verifier rolls back a simulated policy.",
    Tunnel: "Check the Docker link and inspect IPsec evidence."
  };

  async function loadReplay(attackClass) {
    setReplay(null);
    setReplayError("");
    setRunning(true);
    try {
      setReplay({...await runReplay(attackClass), attackClass});
    } catch (error) {
      setReplayError(error.message);
    } finally {
      setRunning(false);
    }
  }

  function openIncident(scope, ref) {
    if (scope === "fixture") {
      setPage("Saved Replay");
      setScenario(ref);
      loadReplay(ref);
      return;
    }
    setDetector("");
    setSeverity("");
    setSelectedId(ref);
    setPage("Incidents");
  }

  return <div className="layout">
    <aside className="sidebar">
      <div className="brand"><span className="brand-mark" aria-hidden="true">A</span><div><strong>AegisNet-AI</strong><small>Security operations</small></div></div>
      <nav aria-label="Dashboard">
        {pages.map(([name, icon]) => <button key={name} onClick={() => setPage(name)} aria-current={page === name ? "page" : undefined}>
          <span aria-hidden="true">{icon}</span>{name}
        </button>)}
      </nav>
      <a className="external" href="http://localhost:8501/" target="_blank" rel="noreferrer">Open Streamlit <span aria-hidden="true">↗</span></a>
    </aside>
    <main>
      <header className="topbar"><span>Docker lab</span><span className={"connection " + mode}><i aria-hidden="true"/>{connection}</span></header>
      <div className="content">
        <header className="intro"><div><h1>{page}</h1><p>{subtitle[page]}</p></div>
          {selectMode && !["Analytics", "Evaluation Center", "SERA-IDS Knowledge Base"].includes(page) && <label className="view-picker">Data source<select value={mode} onChange={e => selectMode(e.target.value)}>
            <option value="live">Live lab</option><option value="sample">Sample data</option>
          </select></label>}
        </header>
        {feedMessage && <p className="notice" role="status">{feedMessage}</p>}
        {page === "Overview" && <>
          <div className="metrics">
            <div><span>Recent alerts</span><strong>{alerts.length}</strong><small>{mode === "sample" ? "Sample observations" : "Latest 100 at most"}</small></div>
            <div><span>High or critical severity</span><strong>{urgent}</strong><small>In the recent feed</small></div>
            <div><span>Detector classes observed</span><strong>{new Set(alerts.map(a => a.attack_class)).size}<small> / 7</small></strong><small>In the recent feed</small></div>
          </div>
          <div className="columns overview">
            <Card title="Detector activity" subtitle="Alert count in the current feed"><Activity alerts={alerts} /></Card>
            <Card title="Latest observation" subtitle="Detector evidence">{<Evidence incident={alerts[0]} />}</Card>
          </div>
          <Card title="Recent alerts" action={<button className="secondary" onClick={() => setPage("Incidents")}>View incidents <span aria-hidden="true">→</span></button>}>
            <IncidentTable alerts={alerts.slice(0, 6)} select={id => {setDetector(""); setSeverity(""); setSelectedId(id); setPage("Incidents");}} />
          </Card>
          {mode === "live" && <ActivityLog />}
        </>}
        {page === "Incidents" && <div className="stack"><div className="columns">
          <Card title="Alert feed" subtitle={visible.length + " matching observations"} action={mode === "live" && <button className="secondary" onClick={refresh}>Refresh</button>}>
            <div className="filters">
              <label>Detector<select value={detector} onChange={e => setDetector(e.target.value)}><option value="">All detectors</option>
                {Object.entries(labels).map(([key, name]) => <option value={key} key={key}>{name}</option>)}
              </select></label>
              <label>Severity<select value={severity} onChange={e => setSeverity(e.target.value)}>
                <option value="">All severities</option>{["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"].map(item => <option key={item}>{item}</option>)}
              </select></label>
            </div>
            <IncidentTable alerts={visible} selected={selected} select={setSelectedId} />
          </Card>
          <Card title="Selected incident"><Evidence incident={selected} /></Card>
        </div>
          <Investigation scope={mode === "live" && selected ? "live" : null} incidentRef={selected?.id} topology={topology} />
        </div>}
        {page === "Topology" && <NetworkTopology inventory={topology} alerts={alerts} mode={mode} openIncident={openIncident} />}
        {page === "Benchmarks" && <div className="stack"><Benchmarks results={results} />{mode === "live" && <AblationDetails />}</div>}
        {page === "Analytics" && <SecurityAnalytics />}
        {page === "Evaluation Center" && <EvaluationCenter />}
        {page === "Adaptive" && <Adaptive mode={mode} />}
        {page === "Correlation" && <Correlation mode={mode} openIncident={openIncident} />}
        {page === "SERA-IDS Knowledge Base" && <SeraKnowledge />}
        {page === "Decision Reviews" && <Reviews defaultFeed={mode === "sample" ? "replay" : "live"} />}
        {page === "Defense Workflow" && <DefenseWorkflow />}
        {page === "Recovery" && <Recovery />}
        {page === "Tunnel" && <Tunnel mode={mode} />}
        {page === "Saved Replay" && <div className="stack"><div className="columns replay">
          <Card title="Choose a fixture" subtitle="Saved summaries · no live traffic">
            <form onSubmit={event => { event.preventDefault(); loadReplay(scenario); }}>
              <label>Scenario<select value={scenario} onChange={e => setScenario(e.target.value)} disabled={running}>
                <optgroup label="Saved fixtures">{scenarios.map(key => <option value={key} key={key}>{labels[key]}</option>)}</optgroup>
                <optgroup label="In-memory observations">{simulations.map(key => <option value={key} key={key}>{labels[key]}</option>)}</optgroup>
              </select></label>
              <button className="primary" disabled={running || !runReplay}>{running ? "Checking fixture…" : "Preview response"}</button>
              {!runReplay && <p className="empty">Connect the Python API to run a fixture.</p>}
            </form>
            {replayError && <p className="notice" role="alert">{replayError}</p>}
          </Card>
          <Card title="Replay evidence">{replay ? <>
            <Evidence incident={replay.alert} />
            <div className="decision"><Tag value="DRY RUN" /><h3>{replay.status}</h3><p>{replay.reason}</p>
              {replay.actions.length > 0 && <ul>{replay.actions.map((action, index) => <li key={index}>{action.replaceAll("_", " ")}</li>)}</ul>}
            </div>
          </> : <p className="empty" role="status">{running ? "Evaluating the saved alert…" : "A validated response will appear here after preview."}</p>}</Card>
        </div>
          {replay && <Investigation scope={replay.source === "simulation" ? "simulation" : "fixture"}
            incidentRef={replay.attackClass} topology={topology} />}
        </div>}
      </div>
    </main>
  </div>;
}
