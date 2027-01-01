import React, {useState} from "react";
import {labels} from "./model.js";
import {useResource} from "./workflows.jsx";
import {HistoricalIntelligence} from "./security-history.jsx";
import {DefenseEffectiveness} from "./defense-effectiveness.jsx";
import {ProviderStatus} from "./provider-status.jsx";
import {ThreatForecast} from "./threat-forecast.jsx";
import {SensorHealth} from "./sensor-health.jsx";
import {ResearchReport} from "./research-report.jsx";

const sources = [["live", "Live"], ["replay", "Replay"], ["simulated", "Simulated"], ["ipsec", "IPsec benchmark"],
  ["response", "Defense response benchmark"], ["tunnel-recovery", "Tunnel recovery benchmark"], ["effectiveness", "Defense effectiveness"], ["providers", "AI provider status"], ["sensor-health", "Sensor health"], ["forecast", "Predictive threat intelligence"], ["history", "History"], ["research-report", "Research report"]];
const windows = [[24, "Last 24 hours"], [168, "Last 7 days"], [720, "Last 30 days"]];
const number = new Intl.NumberFormat(undefined, {maximumFractionDigits: 3});

function present(value) {
  if (value == null) return "—";
  return typeof value === "number" ? number.format(value) : labels[value] ?? value;
}

function AnalyticsTable({table}) {
  return <section className="card">
    <div className="card-heading"><h2>{table.title}</h2></div>
    {table.rows.length ? <div className="table-scroll"><table>
      <thead><tr>{table.columns.map(column => <th key={column}>{column}</th>)}</tr></thead>
      <tbody>{table.rows.map((row, i) => <tr key={i}>
        {row.map((value, index) => <td key={index}>{present(value)}</td>)}
      </tr>)}</tbody>
    </table></div> : <p className="empty">No matching measurements.</p>}
  </section>;
}

function LiveTrend({trend, hours}) {
  const max = Math.max(...trend.flatMap(point => [point.Alerts, point["HTTP checks"]]), 1);
  const stamp = new Intl.DateTimeFormat(undefined, {timeZone: "UTC", month: "short", day: "numeric",
    ...(hours === "24" ? {hour: "2-digit", hourCycle: "h23"} : {})});
  return <section className="card">
    <div className="card-heading"><div><h2>Live event counts over time</h2>
      <p>{hours === "24" ? "Hourly" : "Daily"} UTC buckets with events</p></div></div>
    <div className="analytics-trend">
      {trend.map(point => <div className="analytics-trend-row" key={point.time}>
        <time dateTime={point.time}>{stamp.format(new Date(point.time))}</time>
        <div>{["Alerts", "HTTP checks"].map((label, index) => <div className="analytics-trend-series" key={label}>
          <span>{label}</span><span aria-hidden="true" className="track">
            <span style={{width: (100 * point[label] / max) + "%", background: index ? "#69acd8" : undefined}}/>
          </span><strong>{point[label]}</strong>
        </div>)}</div>
      </div>)}
    </div>
  </section>;
}

export function SecurityAnalytics() {
  const [source, setSource] = useState("live");
  const [hours, setHours] = useState("168");
  const route = ["effectiveness", "providers", "sensor-health", "forecast", "history", "research-report"].includes(source) ? null : "analytics?" + new URLSearchParams({source, hours});
  const {data, error, reload} = useResource(route, source === "live" ? 15000 : 0);

  return <div className="stack">
    <section className="card">
      <div className="card-heading"><div><h2>Measurement source</h2>
        <p>Choose a source to see its own measurements and sample counts.</p></div>
        {route && <button type="button" className="secondary" onClick={reload}>Refresh analytics</button>}
      </div>
      <div className="analytics-controls">
        <div role="group" aria-label="Analytics source">
          {sources.map(([key, name]) => <button type="button" className="secondary" key={key}
            aria-pressed={source === key} onClick={() => setSource(key)}>{name}</button>)}
        </div>
        {["live", "simulated"].includes(source) && <label>Analytics window<select value={hours} onChange={e => setHours(e.target.value)}>
          {windows.map(([key, name]) => <option key={key} value={key}>{name}</option>)}
        </select></label>}
      </div>
      {error && <p className="notice" role="alert">{error}</p>}
      {route && !data && !error && <p className="empty" role="status">Loading analytics…</p>}
      {data?.latest_at && <p className="empty">{["ipsec", "response", "tunnel-recovery"].includes(source) ? "Benchmark completed" : "Latest contributing event"} · {new Date(data.latest_at).toISOString()}</p>}
      {data?.notices.map(note => <p className="empty analytics-note" key={note}>{note}</p>)}
    </section>
    {source === "effectiveness" && <DefenseEffectiveness />}
    {source === "providers" && <ProviderStatus />}
    {source === "sensor-health" && <SensorHealth />}
    {source === "forecast" && <ThreatForecast />}
    {source === "history" && <HistoricalIntelligence />}
    {source === "research-report" && <ResearchReport />}
    {data?.metrics.length > 0 && <div className="metrics workflow-metrics analytics-metrics">
      {data.metrics.map(item => <div key={item.label}>
        <span>{item.label}</span>
        <strong>{present(item.value)}{item.value != null && item.unit && <small>{item.unit === "%" ? "%" : " " + item.unit}</small>}</strong>
        <small>{item.basis}</small>
      </div>)}
    </div>}
    {data?.trend.length > 0 && <LiveTrend trend={data.trend} hours={hours}/>}
    {data?.tables.map(table => <AnalyticsTable key={table.title} table={table}/>)}
  </div>;
}
