import React, {useState} from "react";
import {labels} from "./model.js";
import {LiveTopology, riskClass, TopologyMap} from "./topology.jsx";
import {useResource} from "./workflows.jsx";

const stamp = at => new Date(at).toISOString().slice(0, 19).replace("T", " ") + " UTC";

export function NetworkTopology(props) {
  const [view, setView] = useState("status");
  return <div className="stack">
    <div className="filters" role="group" aria-label="Topology view">
      <button className="secondary" aria-pressed={view === "status"} onClick={() => setView("status")}>Network status</button>
      <button className="secondary" aria-pressed={view === "risk"} onClick={() => setView("risk")}>Risk heatmap</button>
    </div>
    {view === "risk" ? <NetworkRisk {...props} /> : <LiveTopology {...props} />}
  </div>;
}

function NetworkRisk({mode, alerts, openIncident}) {
  const [source, setSource] = useState("saved");
  const [hours, setHours] = useState("24");
  const [modeled, setModeled] = useState(false);
  const [selection, select] = useState(null);
  const evidence = mode === "sample" ? "saved" : source;
  const phase = evidence === "saved" && modeled ? "modeled" : "observed";
  const {data, error, reload} = useResource("topology/risk?" + new URLSearchParams({source: evidence, hours, phase}),
    evidence === "recorded" ? 15000 : 0);
  const rows = data ? [...data.nodes, data.unattributed] : [];
  const picked = rows.find(row => row.id === selection) ?? rows.reduce((best, row) =>
    !best || row.score > best.score ? row : best, null);

  return <div className="stack">
    <section className="card stack">
      <div className="card-heading"><div>
        <h2>Network-wide security risk heatmap</h2>
        <p>Higher scores reflect more severe and recent alerts. Select a device to inspect its evidence.</p>
      </div><button className="secondary" onClick={reload}>Refresh risk</button></div>
      <div className="filters">
        <label>Risk evidence<select value={evidence} disabled={mode === "sample"} onChange={event => setSource(event.target.value)}>
          <option value="saved">Saved incidents</option><option value="recorded">Recorded lab alerts</option>
        </select></label>
        <label>Risk window<select value={hours} onChange={event => setHours(event.target.value)}>
          <option value="24">24 hours</option><option value="168">7 days</option>
        </select></label>
        {evidence === "saved" && <label className="risk-toggle">
          <input type="checkbox" checked={modeled} onChange={event => setModeled(event.target.checked)} />
          Show simulated DNS containment
        </label>}
      </div>
      {error && <p className="notice" role="alert">{error}</p>}
      {!data && !error && <p role="status">Reading incident evidence…</p>}
      {data && <>
        <p>{data.feed} · {data.source === "saved" ? "Example time" : "As of"} {stamp(data.as_of)}
          {data.phase === "modeled" && " · Simulated response"}</p>
        <div className="metrics workflow-metrics">
          <div><span>Overall risk</span><strong>{data.overall}/100</strong><small>Highest device or unattributed score</small></div>
          <div><span>Devices with recent evidence</span><strong>{data.nodes.filter(node => node.count > 0).length}</strong></div>
          <div><span>Unattributed alerts</span><strong>{data.unattributed.count}</strong></div>
        </div>
        <TopologyMap nodes={data.nodes} edges={data.edges} selected={picked?.id} select={select} risk />
        <button className={"topology-device risk-" + riskClass(data.unattributed.level)}
          aria-pressed={picked?.id === data.unattributed.id} onClick={() => select(data.unattributed.id)}>
          <strong>Unattributed activity</strong>
          <span className="risk-value">{data.unattributed.score}/100 · {data.unattributed.level}</span>
        </button>
        <details>
          <summary>How risk is scored</summary>
          <p>Severity contributes 10, 25, 40, or 65 points. Points decay across the selected window. Only the strongest
            alert of each detector class contributes to each row. Recorded isolation with a linked passing probe
            halves that alert’s points until rollback or failed verification. The saved example can illustrate the same
            adjustment for DNS. Quiet or unmonitored periods may have no evidence.</p>
        </details>
      </>}
    </section>
    {data && picked && <section className="card stack">
      <div className="card-heading"><div>
        <h2>{picked.hostname}</h2><p>{picked.count} recent alert{picked.count === 1 ? "" : "s"} · {picked.level}</p>
      </div></div>
      <h3>Risk trend</h3>
      <div className="risk-trend" aria-label="Risk snapshots in chronological order">
        {data.trend.map(({at, scores}) => <div key={at} className="risk-trend-row">
          <time dateTime={at}>{stamp(at).slice(5, 16)} UTC</time><meter min="0" max="100" value={scores[picked.id]}
            aria-label={stamp(at)} /><span>{scores[picked.id]}/100</span>
        </div>)}
      </div>
      <h3>Recent incident evidence</h3>
      {picked.count ? <div className="table-scroll"><table>
        <thead><tr><th>Incident</th><th>Detector</th><th>Source evidence</th><th>Response</th><th>Points</th></tr></thead>
        <tbody>{picked.incidents.map(item => <tr key={item.ref}>
          <th scope="row">{item.fixture || mode !== "sample" && alerts.some(alert => alert.id === item.ref)
            ? <button className="secondary" onClick={() => openIncident(item.fixture ? "fixture" : "live", item.fixture ?? item.ref)}>{item.ref}</button>
            : item.ref}</th>
          <td>{labels[item.attack_class] ?? item.attack_class} · {item.severity}<br/><small>{stamp(item.at)}</small></td>
          <td>{item.attribution}</td><td>{item.response}</td>
          <td>{item.points.toFixed(1)}{!item.counted && " · class already counted"}</td>
        </tr>)}</tbody>
      </table></div> : <p>No recent alerts were attributed to this row.</p>}
      {picked.count > picked.incidents.length && <p>Showing the latest {picked.incidents.length} alerts.</p>}
    </section>}
  </div>;
}
