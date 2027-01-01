import React, {useState} from "react";
import {labels} from "./model.js";
import {useResource} from "./workflows.jsx";

const percentage = value => value == null ? "—" : (value * 100).toFixed(1) + "%";

export function ThreatForecast() {
  const {data, error, reload} = useResource("threat-forecast");
  const [selection, setSelection] = useState("lab");
  const row = data?.series.find(item => item.id === selection) ?? data?.series[0];
  const holdout = row?.evaluation;
  const covered = row?.covered_evaluation;
  const maxAlerts = Math.max(1, ...(row?.trend.map(item => item.alerts) ?? []));

  return <section className="card stack">
    <div className="card-heading"><div>
      <h2>Predictive threat intelligence</h2>
      <p>Estimates the chance that the sensor log will record an alert during a UTC day. See Sensor health for capture coverage.</p>
    </div><button type="button" className="secondary" onClick={reload}>Refresh forecast</button></div>
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading forecast…</p>}
    {data && !row && <p>No eligible recorded sensor alerts in the last 90 days.</p>}
    {row && <>
      <label>Forecast scope<select value={row.id} onChange={event => setSelection(event.target.value)}>
        {data.series.map(item => <option key={item.id} value={item.id}>{labels[item.name] ?? item.name}</option>)}
      </select></label>
      <p>{data.historical ? "Historical forecast" : "Forecast for the current UTC day"} · {data.forecast_date}
        {" · "}Warning threshold {percentage(data.threshold)}</p>
      <div className="metrics workflow-metrics analytics-metrics">
        <div><span>Chance of a recorded alert</span><strong>{percentage(row.probability)}</strong></div>
        <div><span>Alert days in the last 7</span><strong>{row.recent_alert_days ?? "—"}</strong></div>
        <div><span>Alert days in the prior 7</span><strong>{row.prior_alert_days ?? "—"}</strong></div>
      </div>
      {row.notice && <p>{row.notice}</p>}
      {row.trend.length > 0 && <div>
        <h3>Recorded alerts per UTC day</h3>
        <div className="forecast-trend" aria-label="Recorded alert counts by day">
          {row.trend.map(item => <div key={item.date}
            style={{height: Math.max(2, item.alerts / maxAlerts * 100) + "%"}}
            title={`${item.date} · ${item.alerts} recorded alerts`} />)}
        </div>
        <p className="empty">{row.trend[0].date} to {row.trend.at(-1).date}</p>
      </div>}
      {holdout && <div className="stack">
        <h3>Chronological holdout</h3>
        <p>{row.training_days} training days · {holdout.days} held-out days starting {row.holdout_start}
          {" · "}{holdout.alert_days} days with recorded alerts</p>
        <dl className="playback-evidence">
          <div><dt>Warnings</dt><dd>{holdout.warnings}</dd></div>
          <div><dt>False alarms / missed alert days</dt><dd>{holdout.false_alarms} / {holdout.misses}</dd></div>
          <div><dt>Precision / recall</dt><dd>{percentage(holdout.precision)} / {percentage(holdout.recall)}</dd></div>
          <div><dt>False alarm rate</dt><dd>{percentage(holdout.false_alarm_rate)}</dd></div>
          <div><dt>Brier score / baseline Brier</dt><dd>{holdout.brier.toFixed(3)} / {holdout.baseline_brier.toFixed(3)}</dd></div>
        </dl>
        <p className="empty">Lower Brier scores are better. The baseline uses the same training window’s overall alert-day rate.</p>
        {covered ? <p>Fully covered holdout · {covered.days} of {holdout.days} days · {covered.misses} missed alert days
          {" · "}{covered.false_alarms} false alarms · Brier {covered.brier.toFixed(3)} / baseline {covered.baseline_brier.toFixed(3)}.
          Uses the same historically fitted model.</p> : <p>No held-out UTC day has full recorded sensor coverage.</p>}
        <details><summary>Held-out predictions</summary><div className="table-scroll"><table>
          <thead><tr><th>UTC day</th><th>Estimated chance</th><th>Warning</th><th>Outcome</th></tr></thead>
          <tbody>{row.holdout.map(item => <tr key={item.date}>
            <th scope="row">{item.date}</th><td>{percentage(item.probability)}</td>
            <td>{item.probability >= data.threshold ? "Yes" : "—"}</td>
            <td>{item.alert_recorded ? "Alert recorded" : "No alert recorded"}</td>
          </tr>)}</tbody>
        </table></div></details>
      </div>}
    </>}
  </section>;
}
