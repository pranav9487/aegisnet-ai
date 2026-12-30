import React, {useState} from "react";
import {downloadApi} from "./api.js";
import {useResource} from "./workflows.jsx";

export function ResearchReport() {
  const [days, setDays] = useState("30");
  const [format, setFormat] = useState("pdf");
  const [downloadError, setDownloadError] = useState("");
  const [busy, setBusy] = useState(false);
  const path = `research-report?days=${days}`;
  const {data, error} = useResource(path);

  async function download() {
    setBusy(true);
    setDownloadError("");
    try {
      await downloadApi(`${path}&format=${format}`, `aegisnet-research-report.${format}`);
    } catch (failure) {
      setDownloadError(failure.message);
    } finally {
      setBusy(false);
    }
  }

  return <section className="card">
    <div className="card-heading"><h2>Automated Research Report</h2></div>
    <div className="filters">
      <label>Incident window<select value={days} disabled={busy} onChange={event => {
        setDays(event.target.value);
        setDownloadError("");
      }}>
        {[7, 30, 90].map(value => <option key={value} value={value}>Last {value} UTC days</option>)}
      </select></label>
      <label>Research report format<select value={format} disabled={busy} onChange={event => setFormat(event.target.value)}>
        <option value="pdf">PDF</option><option value="json">JSON</option>
      </select></label>
      <button type="button" className="secondary" disabled={!data || busy} onClick={download}>
        {busy ? "Preparing report…" : "Download research report"}
      </button>
    </div>
    {(error || downloadError) && <p className="notice" role="alert">{error || downloadError}</p>}
    {!data && !error && <p role="status" className="empty">Loading report preview…</p>}
    {data && <>
      <p>{data.incidents.start_date} to {data.incidents.end_date} (UTC) · {data.incidents.total == null
        ? "Live incident data unavailable" : `${data.incidents.total.toLocaleString()} unique sensor alerts`}</p>
      <div className="table-scroll"><table>
        <thead><tr><th>Benchmark</th><th>Evidence</th><th>Saved runs</th><th>Latest (UTC)</th></tr></thead>
        <tbody>{data.benchmarks.map(section => <tr key={section.id}>
          <td>{section.name}</td><td>{section.evidence_source}</td><td>{section.run_count}</td>
          <td>{section.latest?.at ?? (section.status === "unreadable" ? "Unreadable" : "Unavailable")}</td>
        </tr>)}</tbody>
      </table></div>
    </>}
  </section>;
}
