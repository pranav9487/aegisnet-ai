# React dashboard plan

Run React alongside the current Streamlit dashboard. Local Streamlit stays on port 8501. React development uses port 5173, with a local Flask API on port 8000 behind the Vite proxy.

| Phase | Scope | Acceptance |
| --- | --- | --- |
| 1. React shell | Build Overview, Incidents, Topology, Benchmarks, and Saved Replay with sample data. | Navigation, filters, selected incident, loading feedback and responsive layout work with the API offline. Samples are labeled. |
| 2. Flask API | Expose recent normalized alerts, topology, benchmark summaries and validated saved replays. | Test response contracts, missing data and replay validation. Responses omit raw alert records, policy commands and private configuration. |
| 3. Connect React | Poll a bounded live feed, load topology and reports, and preview one saved fixture on request. | Live and sample data are distinguished. Missing reports and connection problems have visible states. Verify both dashboards independently. |
| 4. Expand parity | Bring over adaptive charts, correlation, review, incident evidence links, rollback demo, and tunnel evidence. | Compare React and Streamlit with the same data. Keep Docker access and policy checks in Python. Define authorization before adding controls that can change lab state. |

The first React release covers phases 1–3. Streamlit remains the complete interface, including the tunnel monitor and recovery controls. The React API reads existing lab artifacts and evaluates approved saved summaries in dry run. It uses the same fixture and defense validation as Streamlit.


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
| `GET /api/replays/<attack_class>` | Saved fixture evidence and validated dry-run actions |

## Verification

- Streamlit checks before promoting the existing commits to local `master` returned `15 passed, 11 warnings`.
- The new Flask contract tests returned `9 passed`. The offline branch suite returned `206 passed, 1 deselected, 11 warnings`. The deselected case requires launching a live attack.
- `npm ci` and `npm run build` succeeded from the WSL checkout with Node.js 22.
- The connected React browser loaded 100 live observations, five lab nodes, both benchmark reports, a filtered sample incident and five validated dry-run fixtures.
- With React and Flask running, Streamlit returned HTTP 200 in 1.79 ms and showed ESP packet and byte increases in both directions.
