import React, {useState} from "react";
import {useResource} from "./workflows.jsx";

export function SensorHealth() {
  const [live, setLive] = useState(true);
  const {data, error, reload} = useResource("sensor-health", live ? 5000 : 0);
  const latest = data?.latest;
  const number = value => value.toLocaleString(undefined, {maximumFractionDigits: 1});
  return <section className="card stack">
    <div className="card-heading"><div>
      <h2>Sensor health and monitoring coverage</h2>
      <p>Coverage measures intervals confirmed by the passive capture loop. Quiet traffic can be covered.
        Gaps indicate missing evidence.</p>
    </div><button type="button" className="secondary" onClick={reload}>Refresh sensor health</button></div>
    <label><input type="checkbox" checked={live} onChange={event => setLive(event.target.checked)} />
      {" "}Auto-refresh sensor health</label>
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Reading sensor health…</p>}
    {data && <>
      <div className="metrics workflow-metrics analytics-metrics">
        <div><span>Capture status</span><strong>{data.status}</strong></div>
        <div><span>Packets this session</span><strong>{latest?.packets.toLocaleString() ?? "—"}</strong></div>
        <div><span>Coverage in last 24 hours</span><strong>
          {data.coverage_24h == null ? "—" : (data.coverage_24h * 100).toFixed(2) + "%"}
        </strong></div>
      </div>
      {latest && <p>Interface {latest.interface} · Last heartbeat {new Date(latest.heartbeat_at).toISOString()}
        {" · "}Processing errors this session {latest.errors}</p>}
      {data.status !== "Capturing" && <p>Check the Docker defender and shared log directory for fresh heartbeat evidence.</p>}
      {data.days.length > 0 && <div className="table-scroll"><table>
        <thead><tr><th>UTC day</th><th>Covered seconds</th><th>Unverified seconds</th></tr></thead>
        <tbody>{data.days.map(row => <tr key={row.date}>
          <th scope="row">{row.date}{row.partial && " (in progress)"}</th>
          <td>{number(row.covered_seconds)}</td>
          <td>{number(row.window_seconds - row.covered_seconds)}</td>
        </tr>)}</tbody>
      </table></div>}
    </>}
  </section>;
}
