import React, {useEffect, useState} from "react";

function downloadPlayback(playback) {
  const blob = new Blob([JSON.stringify(playback, null, 2)], {type: "application/json"});
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${playback.incident}-playback.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function IncidentPlayback({playback}) {
  const [stage, setStage] = useState("");
  const [index, setIndex] = useState(0);
  const [playing, setPlaying] = useState(false);
  const stages = [...new Set(playback.frames.map(frame => frame.stage))];
  const frames = playback.frames.filter(frame => !stage || frame.stage === stage);
  const last = frames.length - 1;
  const frame = frames[index];

  useEffect(() => {
    if (!playing) return;
    const timer = setTimeout(() => {
      const next = Math.min(index + 1, last);
      setIndex(next);
      if (next === last) setPlaying(false);
    }, 1000);
    return () => clearTimeout(timer);
  }, [playing, index, last]);

  function goTo(index) {
    setPlaying(false);
    setIndex(index);
  }

  return <section className="card stack">
    <div className="card-heading"><div>
      <h2>Security Incident Timeline and Forensic Playback</h2>
      <p>Play advances one evidence step per second. UTC times and offsets come from the saved records.</p>
    </div><button type="button" className="secondary" onClick={() => downloadPlayback(playback)}>Download playback evidence</button></div>
    <div className="analytics-controls">
      <label>Filter by stage<select value={stage} onChange={event => {setStage(event.target.value); goTo(0);}}>
        <option value="">All stages</option>
        {stages.map(item => <option key={item}>{item}</option>)}
      </select></label>
      <div role="group" aria-label="Playback controls">
        <button type="button" className="secondary" disabled={!last} onClick={() => {
          if (!playing && index === last) setIndex(0);
          setPlaying(!playing);
        }}>{playing ? "Pause" : "Play"}</button>
        <button type="button" className="secondary" onClick={() => goTo(index - 1)} disabled={index === 0}>Previous step</button>
        <button type="button" className="secondary" onClick={() => goTo(index + 1)} disabled={index === last}>Next step</button>
      </div>
    </div>
    {last > 0 && <label className="playback-seek">Playback position
      <input type="range" min="1" max={frames.length} value={index + 1}
        onChange={event => goTo(Number(event.target.value) - 1)} aria-valuetext={`Step ${index + 1} of ${frames.length}`} />
    </label>}
    <div role="status">
      <p className="empty">{playback.incident} · {playback.source} · Step {index + 1} of {frames.length}</p>
      <h3>{frame.stage}</h3>
      <p>{frame.provenance} · {frame.time ?? "No recorded time"}{frame.elapsed_ms != null && ` · +${frame.elapsed_ms} ms`}</p>
    </div>
    {frame.evidence.length ? <dl className="playback-evidence">{frame.evidence.map(({label, value}) =>
      <div key={label}><dt>{label}</dt><dd>{value}</dd></div>
    )}</dl> : <p className="empty">No additional evidence fields were recorded.</p>}
    {playback.nodes.length > 0 && <div>
      <h3>Configured lab topology</h3><p className="empty">Highlights show the selected step's context.</p>
      <ul className="playback-nodes">{playback.nodes.map(node => <li key={node.ip} data-focused={!!frame.focus[node.ip]}>
        <strong>{node.name}</strong><small>{node.role} · {node.ip}</small>
        {frame.focus[node.ip] && <span>{frame.focus[node.ip]}</span>}
      </li>)}</ul>
    </div>}
    <p className="empty">{playback.outcome}</p>
  </section>;
}
