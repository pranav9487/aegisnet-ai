import React, {useState} from "react";
import {labels} from "./model.js";
import {useResource} from "./workflows.jsx";

const windows = [7, 30, 90];
const benchmarks = [
  ["detectors", "Detector replay"], ["ablation", "SERA-IDS ablation"], ["ipsec", "IPsec performance"],
  ["response", "Defense response"], ["tunnel", "Tunnel recovery"], ["evaluation", "Offline evaluation"],
];
const number = new Intl.NumberFormat(undefined, {maximumFractionDigits: 3});

function HistoryTable({heads, rows}) {
  return <div className="table-scroll"><table>
    <thead><tr>{heads.map(head => <th key={head}>{head}</th>)}</tr></thead>
    <tbody>{rows.map((row, index) => <tr key={index}>
      {row.map((cell, col) => <td key={col}>{cell ?? "—"}</td>)}
    </tr>)}</tbody>
  </table></div>;
}

function Trend({rows, series, name, maximum}) {
  const scale = maximum ?? Math.max(1, ...rows.flatMap(row => series.map(({key}) => row[key])));
  return <div className="analytics-trend" role="group" aria-label={name}>
    {rows.map(row => <div className="analytics-trend-row" key={row.timestamp}>
      <time dateTime={row.timestamp}>{row.label}</time>
      <div>{series.map(({key, label}, index) => <div key={key} className="analytics-trend-series history-series">
        <span>{label}</span>
        <span className="track" aria-hidden="true">
          <span style={{width: (100 * row[key] / scale) + "%", background: index ? "#69acd8" : undefined}} />
        </span>
        <strong>{number.format(row[key])}</strong>
      </div>)}</div>
    </div>)}
  </div>;
}

function RunState({data, error}) {
  if (error) return <p role="alert" className="notice">{error}</p>;
  return !data && <p className="empty" role="status">Loading history…</p>;
}

function BenchmarkTrend({kind, data}) {
  const [chosen, setChosen] = useState("");
  const current = data.metrics.find(metric => metric.key === chosen) ?? data.metrics[0];
  const title = `${current.name} (${current.unit})`;
  const runs = data.runs.map(run => ({...run, ...run.metrics[current.key]}));
  const chart = runs.filter(run => run.value != null).map(run => ({
    timestamp: run.at, label: run.at.slice(0, 19).replace("T", " "), value: run.value,
  }));
  return <>
    <label>Benchmark metric<select value={current.key} onChange={event => setChosen(event.target.value)}>
      {data.metrics.map(metric => <option key={metric.key} value={metric.key}>{metric.name} ({metric.unit})</option>)}
    </select></label>
    {!runs.length ? <p className="empty">No saved runs for this benchmark yet.</p> : <>
      {chart.length >= 2 ? <Trend name={`${kind} · ${title}`} rows={chart} series={[{key: "value", label: current.unit}]}
        maximum={current.unit === "%" ? 100 : undefined} /> :
        <p className="empty">At least two measured runs are needed to plot a trend.</p>}
      <HistoryTable heads={["Run (UTC)", "Timestamp source", title, "Samples"]}
        rows={[...runs].reverse().map(run => [run.at, run.time_source, run.value == null ? null : number.format(run.value),
          run.samples ?? 0])} />
    </>}
  </>;
}

export function HistoricalIntelligence() {
  const [days, setDays] = useState("30");
  const [kind, setKind] = useState("detectors");
  const incidents = useResource(`history/incidents?days=${days}`);
  const benchmark = useResource(`history/benchmarks/${kind}`);
  const daily = incidents.data?.trend.map(row => ({...row, timestamp: row.date, label: row.date}));

  return <div className="stack">
    <section className="card">
      <div className="card-heading"><h2>Historical Security Intelligence</h2>
        <button type="button" className="secondary" onClick={() => {incidents.reload(); benchmark.reload();}}>Refresh history</button>
      </div>
      <h3>Incident trends</h3>
      <p className="empty">Live sensor alerts from the event log. The window includes today in UTC. Only days with recorded alerts appear.</p>
      <label>Incident window<select value={days} onChange={event => setDays(event.target.value)}>
        {windows.map(days => <option key={days} value={days}>Last {days} days (UTC)</option>)}
      </select></label>
      <RunState data={incidents.data} error={incidents.error} />
      {incidents.data && (daily.length ? <>
        <p>{number.format(incidents.data.total)} unique sensor alerts</p>
        <Trend name="Daily live sensor alerts" rows={daily} series={[
          {key: "alerts", label: "Alerts"}, {key: "high_critical", label: "High or critical"}
        ]} />
        <HistoryTable heads={["Detector", "Alerts", "High or critical"]}
          rows={incidents.data.detectors.map(row => [labels[row.detector] ?? row.detector, row.alerts, row.high_critical])} />
      </> : <p className="empty">{incidents.data.missing ? "No live incident log yet." : "No live sensor alerts in this window."}</p>)}
    </section>
    <section className="card">
      <div className="card-heading"><h2>Benchmark trends</h2></div>
      <label>Benchmark<select value={kind} onChange={event => setKind(event.target.value)}>
        {benchmarks.map(([key, label]) => <option key={key} value={key}>{label}</option>)}
      </select></label>
      <RunState data={benchmark.data} error={benchmark.error} />
      {benchmark.data && <BenchmarkTrend key={kind} kind={benchmark.data.name} data={benchmark.data} />}
    </section>
  </div>;
}
