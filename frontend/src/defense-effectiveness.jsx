import React from "react";
import {useAction} from "./workflows.jsx";

export function DefenseEffectiveness() {
  const {run, busy, error, result} = useAction();

  return <section className="card stack">
    <div className="card-heading"><div>
      <h2>Defense effectiveness</h2>
      <p>Live Docker check in a disposable lab. Runs benign HTTP requests before, during, and after a temporary server filter.</p>
    </div>
      <button type="button" className="secondary" disabled={busy}
        onClick={() => run("defense-effectiveness", {})}>Run defense verification</button>
    </div>
    {busy && <p role="status">Checking the temporary Docker lab…</p>}
    {error && <p className="notice" role="alert">{error}</p>}
    {result && <>
      <p role="status"><strong>{result.verified ? "Defense effectiveness verified" :
        "Defense effectiveness unverified. Review the measurements below."}</strong></p>
      <div className="table-scroll"><table>
        <thead><tr><th>Phase</th><th>Protected client</th><th>Test client</th></tr></thead>
        <tbody>{result.stages.map(row => <tr key={row.phase}>
          <th scope="row">{row.phase}</th><td>{row.protected_client}</td><td>{row.test_client}</td>
        </tr>)}</tbody>
      </table></div>
      <p>Temporary filter packet hits · {result.drop_packets}</p>
      <div className="table-scroll"><table>
        <thead><tr><th>ESP direction</th><th>Packets Δ</th><th>Bytes Δ</th></tr></thead>
        <tbody>{[["client_to_server", "Client → Server"], ["server_to_client", "Server → Client"]].map(([key, label]) =>
          <tr key={key}><th scope="row">{label}</th><td>{result.esp[key]?.packets ?? "—"}</td>
            <td>{result.esp[key]?.bytes ?? "—"}</td></tr>
        )}</tbody>
      </table></div>
    </>}
  </section>;
}
