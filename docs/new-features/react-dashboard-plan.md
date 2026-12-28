# React dashboard plan

Run React alongside the current Streamlit dashboard. Local Streamlit stays on port 8501. React development uses port 5173, with a local Flask API on port 8000 behind the Vite proxy.

| Phase | Scope | Acceptance |
| --- | --- | --- |
| 1. React shell | Build Overview, Incidents, Topology, Benchmarks, and Saved Replay with sample data. | Navigation, filters, selected incident, loading feedback and responsive layout work with the API offline. Samples are labeled. |
| 2. Flask API | Expose recent normalized alerts, topology, benchmark summaries and validated saved replays. | Test response contracts, missing data and replay validation. Responses omit raw alert records, policy commands and private configuration. |
| 3. Connect React | Poll a bounded live feed, load topology and reports, and preview one saved fixture on request. | Live and sample data are distinguished. Missing reports and connection problems have visible states. Verify both dashboards independently. |
| 4. Expand parity | Bring over adaptive charts, correlation, review, incident evidence links, rollback demo, and tunnel evidence. | Compare React and Streamlit with the same data. Keep Docker access and policy checks in Python. Define authorization before adding controls that can change lab state. |

React now includes the investigation, adaptive thresholds, correlated alerts, reviews, recovery, and tunnel workflows. It uses the existing Python functions for rule matching, impact projection, feedback, the health verifier, and Docker IPsec. ARP and TCP replay evaluate decoded observations in the Flask process. Streamlit continues to use its own interface for the same lab operations.

## Run locally

From the repository root in Ubuntu WSL, use the project's existing Python virtual environment.

```bash
.venv/bin/python -m pip install -r src/requirements_dashboard_api.txt
.venv/bin/python -m flask --app src.ui.dashboard_api run --host 127.0.0.1 --port 8000
```

In a second terminal, use Node.js 22 with npm and start Vite.

```bash
cd frontend
npm ci
npm run dev
```

Open the [React dashboard](http://localhost:5173/) or the [Streamlit dashboard](http://localhost:8501/). The **Data source** selector changes between the live event feed and sample data. To generate new live observations, start the Docker lab and the passive sensor. The Flask API uses the same default event and benchmark files as the Streamlit dashboard.

| Route | Response |
| --- | --- |
| `GET /api/health` | API readiness |
| `GET /api/incidents` | Up to 100 normalized live alerts from the latest log segment |
| `GET /api/topology` | Lab hosts and configured links |
| `GET /api/benchmarks` | Detector recall and ablation summaries |
| `GET /api/replays/<attack_class>`, `GET /api/simulations/<attack_class>` | Saved fixture or in-memory ARP and TCP observation with a dry-run response |
| `GET /api/activity`, `GET /api/investigation/<scope>/<ref>` | Recent activity, matching rules, validated previews, and recorded outcomes |
| `GET /api/adaptive`, `GET /api/correlation`, `GET /api/impact` | Threshold comparisons, alert timelines, and projected defense impact |
| `GET /api/ablation` | Validated SERA-IDS comparison by method, class, and case |
| `GET /api/reviews`, `POST /api/reviews` | Read or save local analyst feedback |
| `GET /api/failure-history`, `POST /api/recovery-demo`, `POST /api/repeat-case` | Synthetic recovery and its persisted history |
| `POST /api/tunnel`, `POST /api/ipsec-evidence` | Local Docker tunnel checks, confirmed repair, and HTTP/ESP evidence |

## Verification

- The Vite production build succeeded. The offline Python suite passed 210 tests. The live attack integration test was excluded.
- In React, the guided baseline detected an adaptive-only crossing. A 10-second guided correlation returned two alerts and linked to the DNS replay. The impact simulator blocked a protected client projection. Feedback persisted in an isolated review database and exposed the evidence export control.
- A high-latency recovery demo rolled back in React, and the repeat case returned `MONITOR_ONLY` from isolated failure history. ARP and TCP displayed dry-run responses. The ablation report loaded method, class, and case details.
- Both running dashboards returned HTTP 200 with ESP packet and byte growth in both directions. Streamlit also displayed the DNS replay badge and incident ID. The automatic repair decision and its confirmation interval were verified with controlled API test data.
