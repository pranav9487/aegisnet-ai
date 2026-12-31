import React from "react";
import {useResource} from "./workflows.jsx";

const names = {groq: "Groq", gemini: "Gemini", exhausted: "Local fallback"};

export function ProviderStatus() {
  const {data, error, reload} = useResource("provider-status", 5000);
  return <section className="card stack">
    <div className="card-heading"><div>
      <h2>AI provider status</h2>
      <p>Calls made by the dashboard API since startup. Availability reflects the last attempt.</p>
    </div>
      <button type="button" className="secondary" onClick={reload}>Refresh provider status</button>
    </div>
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading provider status…</p>}
    {data && <>
      <p>Last route · {names[data.last_selected] ?? "No requests yet"}</p>
      <div className="metrics workflow-metrics analytics-metrics">
        <div><span>Completed routes</span><strong>{data.routes}</strong></div>
        <div><span>Gemini failovers</span><strong>{data.gemini_failovers}</strong></div>
        <div><span>Provider chains exhausted</span><strong>{data.exhausted}</strong></div>
      </div>
      <div className="table-scroll"><table>
        <thead><tr>{["Provider", "Model", "Configured", "Last attempt", "Latency (ms)", "Requests",
          "Reported tokens", "Invalid replies"].map(label => <th key={label}>{label}</th>)}</tr></thead>
        <tbody>{data.providers.map(row => <tr key={row.provider}>
          <th scope="row">{names[row.provider]}</th><td>{row.model}</td>
          <td>{row.configured ? "Yes" : "No"}</td><td>{row.last_attempt?.status ?? "Awaiting request"}</td>
          <td>{row.last_attempt?.latency_ms ?? "—"}</td><td>{row.requests}</td><td>{row.tokens ?? "—"}</td>
          <td>{row.responses ? `${row.invalid}/${row.responses}` : "—"}</td>
        </tr>)}</tbody>
      </table></div>
    </>}
  </section>;
}
