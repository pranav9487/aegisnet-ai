import React, { useEffect, useState } from "react";
import { Dashboard } from "./dashboard.jsx";
import { readApi } from "./api.js";
import { samples, sampleTopology, sampleResults } from "./model.js";

const emptyTopology = {nodes: [], edges: []};
const emptyResults = {detectors: [], ablation: null};

export function App() {
  const [mode, setMode] = useState("live");
  const [snapshot, setSnapshot] = useState({alerts: [], state: "loading"});
  const [topology, setTopology] = useState(emptyTopology);
  const [results, setResults] = useState(emptyResults);
  const [resourceError, setResourceError] = useState("");
  const [revision, refresh] = useState(0);

  useEffect(() => {
    if (mode !== "live") return;
    const request = new AbortController();
    let timer;
    async function poll() {
      try {
        const data = await readApi("incidents", request.signal);
        if (!request.signal.aborted) setSnapshot({alerts: data.alerts, state: data.feed_status});
      } catch (error) {
        if (!request.signal.aborted) setSnapshot(previous => ({...previous, state: "offline", error: error.message}));
      } finally {
        if (!request.signal.aborted) timer = setTimeout(poll, 5000);
      }
    }
    poll();
    return () => {
      request.abort();
      clearTimeout(timer);
    };
  }, [mode, revision]);

  const online = snapshot.state === "ready" || snapshot.state === "waiting";

  useEffect(() => {
    if (mode !== "live" || !online) return;
    const request = new AbortController();
    async function loadResources() {
      const [graph, reports] = await Promise.allSettled([
        readApi("topology", request.signal),
        readApi("benchmarks", request.signal)
      ]);
      if (request.signal.aborted) return;
      if (graph.status === "fulfilled") setTopology(graph.value);
      if (reports.status === "fulfilled") setResults(reports.value);
      setResourceError([graph, reports].filter(result => result.status === "rejected")
        .map(result => result.reason.message).join(" "));
    }
    loadResources();
    return () => request.abort();
  }, [mode, online, revision]);

  const sample = mode === "sample";
  const connection = sample ? "Sample data" : {
    loading: "Connecting",
    waiting: "Waiting for lab events",
    ready: "Live lab connected",
    offline: "API unavailable"
  }[snapshot.state];
  const feedMessage = sample
    ? "You are viewing fabricated examples. Choose Live lab for recorded observations."
    : {
      loading: "Connecting to the local Flask API…",
      waiting: "The lab event log has not been created. Start the Docker lab and the passive sensor.",
      offline: snapshot.error + (snapshot.alerts.length ? " Showing the last successful read." : "")
    }[snapshot.state] ?? resourceError;

  return <Dashboard
    alerts={sample ? samples : snapshot.alerts}
    topology={sample ? sampleTopology : topology}
    results={sample ? sampleResults : results}
    mode={mode} connection={connection} feedMessage={feedMessage}
    selectMode={setMode} refresh={() => refresh(value => value + 1)}
    runReplay={scenario => readApi((["ARP_POISON_MITM", "TCP_SESSION_HIJACK"].includes(scenario)
      ? "simulations/" : "replays/") + encodeURIComponent(scenario))}
  />;
}
