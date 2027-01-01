import React, {useEffect, useRef, useState} from "react";
import {labels} from "./model.js";
import {useResource} from "./workflows.jsx";

const green = ["Running", "Healthy", "Bridge present"];
const red = ["Unhealthy", "Offline", "Bridge missing"];
const amber = ["Starting", "Restarting", "Paused"];
const peers = new Set(["CLIENT", "SERVER"]);

const sampleEvidence = {
  health: "Running",
  tunnel: {status: "Protected", detail: "Example of HTTP 200 with ESP packet and byte growth in both directions.",
    http_status: 200, latency_ms: 7.4},
  alert: {class: "DNS_SPOOF_MITM", evidence: "Example source MAC"},
  isolation: ["IPv4 input"]
};

export function riskClass(level) {
  return {"No recent evidence": "none", Low: "low", Elevated: "elevated", High: "high"}[level] ?? "none";
}

function stateColor(state) {
  if (green.includes(state)) return "healthy";
  if (red.includes(state)) return "offline";
  if (amber.includes(state)) return "pending";
  return "unknown";
}

export function TopologyMap({nodes, edges, selected, select, protectedPath, risk = false}) {
  const map = useRef(null);
  const canvas = useRef(null);
  const buttons = useRef(new Map());

  useEffect(() => {
    const field = map.current;
    const surface = canvas.current;
    const ctx = surface.getContext("2d");
    if (!ctx) return;

    function draw() {
      const box = field.getBoundingClientRect();
      if (!box.width || !box.height) return;
      const scale = window.devicePixelRatio || 1;
      surface.width = Math.round(box.width * scale);
      surface.height = Math.round(box.height * scale);
      ctx.scale(scale, scale);

      const center = id => {
        const rect = buttons.current.get(id)?.getBoundingClientRect();
        return rect ? [rect.left - box.left + rect.width / 2, rect.top - box.top + rect.height / 2] : null;
      };
      const drawn = new Set();
      const byId = new Map(nodes.map(node => [node.id, node]));
      for (const {src, dst} of edges) {
        const key = [src, dst].sort().join("|");
        if (drawn.has(key)) continue;
        drawn.add(key);
        const from = center(src);
        const to = center(dst);
        if (!from || !to) continue;
        const secure = protectedPath && byId.get(src)?.role !== byId.get(dst)?.role &&
          [src, dst].every(id => peers.has(byId.get(id)?.role));
        const highlighted = src === selected || dst === selected;
        ctx.strokeStyle = secure ? "#79caff" : highlighted ? "#7497ad" : "#3e5267";
        ctx.lineWidth = secure ? 3 : highlighted ? 2 : 1.5;
        ctx.setLineDash(secure || highlighted ? [] : [5, 5]);
        ctx.beginPath();
        ctx.moveTo(...from);
        ctx.lineTo(...to);
        ctx.stroke();
      }
    }

    const observer = new ResizeObserver(draw);
    observer.observe(field);
    for (const button of buttons.current.values()) observer.observe(button);
    draw();
    return () => observer.disconnect();
  }, [nodes, edges, selected, protectedPath]);

  return <div className="topology-map" ref={map} aria-label="Interactive lab devices">
    <canvas ref={canvas} aria-hidden="true"/>
    {nodes.map(node => <button type="button" key={node.id}
      ref={button => { if (button) buttons.current.set(node.id, button); else buttons.current.delete(node.id); }}
      className={"topology-device " + node.role.toLowerCase() + (risk ? " risk-" + riskClass(node.level) : "")}
      aria-pressed={selected === node.id} onClick={() => select(node.id)}>
      <span className="node-role">{node.role}</span>
      <strong>{node.hostname}</strong>
      {risk ? <span className="risk-value">{node.score}/100 · {node.level}</span>
        : <span className={"topology-health " + stateColor(node.health)}>{node.health}</span>}
      {!risk && <span className="topology-flags">
        {node.alert && <span className="topology-health pending">Suspicious</span>}
        {node.isolation?.length > 0 && <span className="topology-health isolated">Isolated</span>}
      </span>}
    </button>)}
  </div>;
}

export function LiveTopology({inventory, alerts, mode, openIncident}) {
  const sample = mode === "sample";
  const resource = useResource(sample ? null : "topology/live", 10000);
  const [picked, select] = useState(null);
  const snapshot = resource.data;
  const nodes = snapshot?.nodes ?? inventory.nodes.map(node => ({
    ...node,
    health: sample ? (node.role === "GATEWAY" ? "Bridge present" : sampleEvidence.health) : "Unknown",
    namespace: node.role === "DEFENDER" ? "Shares target-server networking" : null,
    alert: sample && node.role === "UNTRUSTED" ? sampleEvidence.alert : null,
    isolation: sample && node.role === "UNTRUSTED" ? sampleEvidence.isolation : []
  }));
  const edges = snapshot?.edges ?? inventory.edges;
  const tunnel = sample ? sampleEvidence.tunnel : snapshot?.tunnel;
  const selected = nodes.find(node => node.id === picked) ?? nodes.find(node => node.role === "CLIENT") ?? nodes[0];
  const connected = selected ? edges.filter(edge => edge.src === selected.id || edge.dst === selected.id) : [];
  const names = Object.fromEntries(nodes.map(node => [node.id, node.hostname]));
  const freshness = snapshot?.checked_at ? new Date(snapshot.checked_at).toLocaleTimeString("en-GB", {
    timeZone: "UTC", hour12: false
  }) + " UTC" : null;

  return <div className="stack">
    <section className="card">
      <div className="card-heading">
        <div>
          <h2>Network status</h2>
          <p>{sample ? "Sample topology · illustrative states" : freshness
            ? `Docker checked at ${freshness} · refreshes every 10 seconds` : "Waiting for a live Docker reading"}</p>
        </div>
        {!sample && <button className="secondary" onClick={resource.reload} disabled={!snapshot && !resource.error}>
          Refresh topology
        </button>}
      </div>
      {resource.error && <p className="notice" role="alert">{resource.error}</p>}
      {snapshot && !snapshot.docker_available && <p className="notice">Docker status is unavailable.</p>}
      {snapshot?.feed_state !== undefined && snapshot.feed_state !== "Ready" &&
        <p className="empty">Sensor feed · {snapshot.feed_state}</p>}
      <div className="topology-tunnel">
        <span className={"topology-health " + (tunnel?.status === "Protected" ? "secure" : "unknown")}>
          {tunnel?.status ?? "Unverified"}
        </span>
        <div><strong>Client ↔ Server · IPsec ESP</strong>
          <p>{tunnel?.detail ?? "Waiting for tunnel evidence."}</p>
          {tunnel?.http_status && <p>HTTP {tunnel.http_status} · {tunnel.latency_ms.toFixed(2)} ms</p>}
        </div>
      </div>
      {nodes.length > 0 && <TopologyMap nodes={nodes} edges={edges} selected={selected?.id} select={select}
        protectedPath={tunnel?.status === "Protected"}/>}
      {snapshot && <p className="empty">
        Recent unattributed alerts ({snapshot.alert_window_seconds}s) · {snapshot.unattributed}
        {" · "}Isolation checks · {snapshot.isolation_state}
      </p>}
    </section>

    {selected && <section className="card">
      <div className="card-heading"><div><h2>{selected.hostname}</h2>
        <p>{selected.namespace ?? selected.id} · {selected.can_block_ip === false ? "Protected inventory node" : "Untrusted inventory node"}</p>
      </div></div>
      <dl className="details">
        <div><dt>Device health</dt><dd>{selected.health}</dd></div>
        <div><dt>Suspicious activity</dt><dd>{selected.alert
          ? `${labels[selected.alert.class] ?? selected.alert.class} · ${selected.alert.evidence}`
          : snapshot?.feed_state === "Ready" || sample ? "No recently attributed alerts" : "Waiting for sensor evidence"}</dd></div>
        <div><dt>Isolation</dt><dd>{selected.isolation?.length
          ? `MAC drop rule present · server ${selected.isolation.join(" and ")}`
          : snapshot?.isolation_state === "Checked" || sample
            ? "No matching server input rule" : "Server input rules partly or entirely unverified"}</dd></div>
      </dl>
      {!sample && alerts.some(alert => alert.id === selected.alert?.id) && <button className="secondary" onClick={() => openIncident("live", selected.alert.id)}>
        View alert evidence
      </button>}
      <details className="topology-links">
        <summary>Configured links ({connected.length})</summary>
        <div className="link-list">{connected.map(({src, dst, label}, index) => <div key={index}>
          <span>{names[src] ?? src}</span><span aria-hidden="true">→</span>
          <span>{names[dst] ?? dst}</span><small>{label}</small>
        </div>)}</div>
      </details>
    </section>}
  </div>;
}
