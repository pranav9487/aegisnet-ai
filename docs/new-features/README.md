# AegisNet-AI new features

Start the dashboard from the repository root with the project’s Python environment.

```bash
.venv/bin/python -m streamlit run src/ui/dashboard.py --server.address 127.0.0.1
```

Open the [SOC dashboard](http://localhost:8501). The saved fixtures work with the frontend alone. Live monitoring and the ARP and TCP simulations require the Docker lab.

For a suggested presentation order and the measured Docker results, open the [step-by-step viva walkthrough](viva-walkthrough.md).

## Tamper-Evident Forensic Audit Trail

- **What it does** Seals a timestamped snapshot of the selected incident’s redacted evidence. SHA-256 links the alert, available recorded events, catalog match, dry run, and outcome in order. Verification identifies changed, missing, or reordered records.
- **How to use it** Open a saved incident in either dashboard and select **Seal incident evidence**. Download the audit bundle and its checkpoint. Keep the checkpoint separately in a trusted location. To recheck, select the same seal, attach the previously saved checkpoint, and click **Verify audit trail**.
- **Why use it** Check that exported evidence matches the copy sealed for review. A stored checkpoint checks local consistency. A separately retained checkpoint supplies an independent reference. Seals capture the evidence available when you click and preserve its live, replay, or simulated labels.

## Counterfactual AI Decision Analysis

- **What it does** Compares the monitor-only baseline, the defender’s current dry-run proposal, and applicable alternatives for one saved incident. Each row shows the proposed action, safety verdict, and modeled effect. Expand **Compare projected paths** for the service-path matrix.
- **How to use it** In React, open **Saved Replay**, pick **UDP flooding**, then click **Preview response → Compare responses**. In Streamlit, choose **UDP flooding** under **Docker detector simulation**, load the saved fixture with **Simulate attack**, and click **Compare responses** in the evidence view. The 50 and 25 packets/s caps have the same modeled path effect. Switch to **DNS spoofing** to see a case where the topology cannot determine the outcome.
- **Why use it** See whether a more restrictive response has a demonstrated benefit in the model. The analysis rejects protected-client isolation and explains when a response lacks source evidence or covers the wrong endpoint. These dry-run projections need no model-provider credentials and provide no measured recovery or availability result.

## Network-Wide Security Risk Heatmap

- **What it does** Colors inventory devices by severity-weighted recent incident evidence. Select a device or **Unattributed activity** to see its trend, contributing incidents, and recorded response evidence. Overall risk is the highest score across those rows.
- **How to use it** In React, open **Topology → Risk heatmap**. In Streamlit, open **Topology** from the sidebar. Keep **Saved incidents** and the **24 hours** window for the demo. Select `red-attacker` and compare **80/100** with **67/100** after turning on **Show simulated DNS containment**. Unattributed flood activity stays at **53/100**.
- **Why use it** See which device the evidence points to, which alerts lack a reliable source match, and how a response affects the score. **Recorded lab alerts** reads the local event log. A zero score can reflect missing or expired evidence. The saved containment toggle changes the example only.

## Autonomous Defense Confidence Scoring

- **What it does** Scores saved defense evidence from 0 to 100. The breakdown shows detector evidence (35 points), a same-class symbolic rule match (15), a validated dry-run plan (20), and modeled service impact (30 for low impact, 10 for review). The score uses fixed weights. It has no probability calibration and requires no provider call or live telemetry.
- **How to use it** Open **Defense Workflow** in React or from the Streamlit sidebar. Choose **DNS spoofing**, **Autonomous**, and **Healthy connection**, then select **Run workflow**. The saved fixture scores **80/100** and offers **Approve simulation**. With the same mode and probe, **UDP flooding** scores **100/100** and runs the simulation automatically.
- **Why use it** The factor breakdown explains why a proposed response runs, needs approval, or is withheld. Scores of 90–100 are eligible for autonomous simulation only with low modeled impact. Scores of 70–89 require approval. Scores of 40–69 recommend increased monitoring, and lower scores recommend recording the evidence and reassessing. Assisted mode requires approval for eligible simulations. Policy and protected-path checks still apply.

## Sensor Health and Monitoring Coverage

- **What it does** Records capture-loop heartbeats every five seconds with the interface, session packet count and processing errors. Shows current capture status, coverage over the last 24 hours, and covered and unverified seconds for seven UTC days. Docker restarts the sensor when its process exits.
- **How to use it** From the WSL checkout, run `docker compose up -d target-server victim-client blue-ai-defender`. In React choose **Analytics → Sensor health**. In Streamlit choose **Sensor health** under **Security Performance Analytics**. To demonstrate a gap, run `docker compose pause blue-ai-defender`, wait for **Heartbeat stale**, then run `docker compose unpause blue-ai-defender` and wait for **Capturing**.
- **Why use it** A quiet capture window can still show coverage. Gaps, including historical periods before heartbeats were collected, are unverified. Coverage measures capture-loop activity and does not certify that all packets reached the sensor. **Predictive threat intelligence** also scores the existing holdout separately on UTC days with complete recorded coverage, when available.

## Predictive Threat Intelligence

- **What it does** Estimates the chance of at least one recorded sensor alert in a UTC day. It uses recent alert-day frequency and changes from the prior week. Results are available lab-wide, by observed detector class, and by attributed lab source when the history supports a forecast.
- **How to use it** In either dashboard, open **Analytics → Predictive threat intelligence**, select a forecast scope, and expand **Held-out predictions**. Compare the chronological holdout with the training base rate using Brier score, false alarms, and missed alert days.
- **Why use it** Check whether recent activity has measurable predictive value on later data. The dashboard labels historical forecasts and withholds probabilities when the training data is insufficient. The separate fully covered holdout score appears when heartbeat evidence spans a complete holdout day. Run `.venv/bin/python -m src.ui.threat_forecast --events logs/aegis_events.jsonl` to export the evaluation as JSON, or `.venv/bin/python -m pytest tests/test_threat_forecast.py -q` to run the forecast tests.

## Security Incident Timeline and Forensic Playback

- **What it does** Replays a selected incident’s detector alert and linked backend events in timestamp order. Current catalog matches and dry-run previews appear as separately labeled analysis steps. The topology highlights the reported endpoints or configured devices relevant to the current step.
- **How to use it** Open **Incidents** or **Saved Replay** in React. In Streamlit, select the incident under **Incident Evidence and Recovery** and expand **Security Incident Timeline and Forensic Playback**. Use **Play**, **Pause**, **Previous step**, **Next step**, the position slider, or **Filter by stage**. **Download playback evidence** exports the full redacted snapshot as JSON. In Streamlit, use **Refresh timeline** to reload the selected incident’s evidence. Run `.venv/bin/python -m pytest tests/test_incident_playback.py -q` from the repository root for the playback checks.
- **Why use it** Walk through what the defender observed and which outcomes the log supports. Recorded timestamps and offsets remain visible during playback. A saved fixture can show rule matches and a dry-run response even when it has no historical enforcement or recovery events.

## Self-Improving SERA-IDS Knowledge Base

- **What it does** Turns a saved false-positive decision review into a proposed exclusion for one matching rule. The evaluator compares the current and candidate SERA-IDS shortlists across the labeled synthetic cases, including benign controls. It checks for lost correct classifications and newly recommended non-monitor actions.
- **How to use it** Open **SERA-IDS Knowledge Base** in React or from the Streamlit sidebar. Choose an eligible false-positive review and rule, then select **Propose revision → Evaluate revision**. Inspect the per-case changes, confirm approval, and select **Approve revision**. Use **Confirm rollback → Roll back revision** to restore the prior rule version or its original indexed definition.
- **Why use it** Trace a rule change to analyst feedback, evaluate its effect before activation, and compare the same incident again with the approved predicates. Revisions apply to the dashboard SERA-IDS Decision Comparison and use the existing local index and cached MiniLM model. Approval changes predicate evaluation. The feature evaluates catalog guidance offline. Both dashboards use `logs/sera-knowledge.db` by default. For a rehearsal, set `AEGIS_SERA_KNOWLEDGE_FILE` and `AEGIS_REVIEWS_FILE` to the same temporary database paths in both dashboard processes. Run `.venv/bin/python -m pytest tests/test_sera_knowledge.py -q` for the lifecycle checks.

## AI Provider Reliability and Automatic Failover

- **What it does** Tries Groq first and Gemini second. Timeouts, provider errors, and invalid triage replies trigger failover. When both providers fail, the defender uses its local deterministic logic and the decision comparison still shows its deterministic result.
- **How to use it** Set `GROQ_API_KEY` and `GEMINI_API_KEY` in the local `.env`. In either dashboard, open the saved DNS fixture, then choose **Explainable AI Decision Comparison → Run LLM triage**. Open **AI provider status** under Analytics to see the provider, model, latency, reported token totals, invalid replies, and failover counts for that dashboard process.
- **Why use it** Verify where a decision came from and distinguish rate limits, timeouts, credential failures, and rejected replies. Status is based on actual requests and resets on process restart. Override either model with `GROQ_MODEL` or `GEMINI_MODEL`. Run the credential-free checks with `.venv/bin/python -m pytest tests/test_provider_reliability.py -q`.

## Defense Effectiveness Verification

- **What it does** Runs benign HTTP requests from a protected IPsec client and a test client before, during, and after a temporary MAC-based filter in a disposable Docker lab.
- **How to use it** Start Docker Desktop. Open **Analytics** in React or **Security Performance Analytics** in Streamlit, select **Defense effectiveness**, and click **Run defense verification**. From the repository root, the same check runs with `.venv/bin/python -m src.workload.defense_effectiveness`. The Docker benchmarks and this check share the disposable subnet, so run them one at a time.
- **Why use it** Show that the filter dropped test traffic while the protected client received HTTP 200 and ESP counters rose in both directions. The last phase confirms both clients can reach the server after removal. Results cover this HTTP filter and the sampled requests in the disposable lab.

## Pull request CI

- **What it does** Runs the offline Python test suite with Python 3.11 and builds the React frontend with Node.js 22. The Python tests use local fixtures and temporary storage, so they need no Docker lab, API keys, or downloaded embedding model.
- **How to use it** Open or update a pull request on GitHub. Under **Checks**, open **Offline Python tests** or **React production build** to inspect the logs. The workflow lives in [.github/workflows/pr-ci.yml](../../.github/workflows/pr-ci.yml).
- **Run locally** Install Python dependencies with `python -m pip install -r src/requirements_dashboard_api.txt`, then run `python -m pytest tests -m 'not integration' -q` from the repository root. In `frontend`, run `npm ci` followed by `npm run build`.

The real embedding retrieval test is available separately with `python -m pytest tests/test_experience_store.py::test_diverse_retrieval_with_cached_model`. It requires the cached model and a bootstrapped rule catalog.

## Automated Research Report Generator

- **What it shows** A consolidated report with a daily sensor alert chart, a detector breakdown, and results from Detector replay, SERA-IDS ablation, IPsec performance, Defense response, Tunnel recovery, and Offline evaluation. Benchmark tables show the two most recent saved runs when available, with timestamps and sample counts.
- **How to use it** Open **Analytics → Research report** in React or **Security Performance Analytics → Research report** in Streamlit. Choose 7, 30, or 90 UTC days for the incident log, select **PDF** or **JSON**, and click **Download research report**. The PDF includes charts and tables. JSON provides the same underlying figures for analysis.
- **Why use it** Include measured results in the research write-up with evidence labels and limits. The generator reads existing reports and the incident log. The incident date filter applies only to the live log, and each benchmark uses its own saved history.

## Automated Incident Reports

- **What it does** Exports the selected incident as a formatted PDF, structured JSON, or spreadsheet-ready CSV. It includes the alert, MITRE ATT&CK mapping, matched rule predicates, policy checks, linked timeline, and the recorded outcome.
- **How to use it** In React, open **Incidents** or **Saved Replay** and choose an incident. In Streamlit, find **Incident Evidence and Recovery** and select the incident. Set **Report format** and click **Download Incident Report**.
- **Why use it** Preserve evidence for a viva or incident review. Live, saved replay, and simulated reports are labeled, with a separate label for dry-run previews or simulated entries in a live timeline. IPsec and recovery are described only to the extent supported by linked evidence. Raw packets, commands, key material, and private notes are excluded.

## Automated Evaluation Center

- **What it does** Runs 20 offline trials and 20 paired benign controls for each of the seven detectors. It reports recall, alert schema validity, matching rule predicates, policy safety, and the outcome of three synthetic recovery checks.
- **How to use it** Open **Evaluation Center** in React or **Automated Evaluation Center** in Streamlit. Click **Run offline evaluation**. Use **Evaluation history** to open an earlier run and compare it with its predecessor.
- **Why use it** Catch regressions before a release or viva. The reports show that a healthy probe keeps the simulated policy, while high latency and packet loss trigger rollback and a follow-up probe. Policy checks use deterministic previews and dry-run validation. All results are offline evidence.

## IPsec Performance Benchmark

- **What it shows** Sample counts, HTTP 200 success rates, median latency, and p95 latency for the same benign HTTP request with IPsec off and on. The ESP table shows packet and byte increases in both directions during the protected samples.
- **How to use it** Start Docker Desktop. From the repository root, run `.venv/bin/python -m src.workload.ipsec_benchmark --samples 40`. Open **Analytics** in React or **Security Performance Analytics** in Streamlit, then choose **IPsec benchmark**. Rerun the command to refresh the result.
- **Why use it** Measure the latency difference under repeatable lab conditions. The runner uses a temporary Docker network and the same two containers throughout. It warms up each of four measurement blocks (off, on, on, off). Warm-ups are excluded. Median and nearest-rank p95 use successful requests only. The results describe this Docker lab and workload.

## Defense Response Time Benchmark

- **What it shows** Mean, median, p95, and sample counts for detection and deterministic response decisions across seven offline detector classes. A separate table shows the real HTTP probe, rollback, and recovery timings from a controlled Docker fault.
- **How to use it** Start Docker Desktop. From the repository root, run `.venv/bin/python -m src.workload.defense_response_benchmark --trials 20 --docker-trials 5`. Open **Analytics** in React or **Security Performance Analytics** in Streamlit and choose **Defense response benchmark**.
- **Why use it** Compare detector processing time and false positives on paired benign controls, then measure how long it takes to confirm HTTP recovery after a failed probe. Docker rolls back a temporary pause by unpausing the disposable server. Recovery time starts at the failed check. The pause is an administrative test fault and the HTTP success rate includes the deliberately failed requests. Policy previews run in dry run.

## Tunnel Recovery Benchmark

- **What it shows** Docker restart duration, sampled downtime, and time to verify protected HTTP after restarting the server peer. The dashboard shows sample counts, mean, median, p95, and per-trial ESP packet and byte increases.
- **How to use it** Start Docker Desktop and run `.venv/bin/python -m src.workload.tunnel_recovery_benchmark --trials 5` from the repository root. Open **Analytics** in React or **Security Performance Analytics** in Streamlit, then choose **Tunnel recovery benchmark**.
- **Why use it** Measure recovery on a disposable Docker network. The benchmark confirms protected HTTP before the restart, probes during the restart, and reapplies managed IPsec if state is missing. It verifies recovery with HTTP 200 and rising ESP counters in both directions. Sampled downtime starts at the first failed probe and ends at verification, so it depends on the probe cadence and includes verification overhead.

## Historical Security Intelligence

- **What it shows** Daily live sensor alert counts, high or critical alerts, and a detector breakdown for 7, 30, or 90 UTC days. Benchmark charts show saved runs with per-metric sample counts. Choose Detector replay, SERA-IDS ablation, IPsec performance, Defense response, Tunnel recovery, or Offline evaluation.
- **How to use it** Open **Analytics → History** in React or choose **History** under **Security Performance Analytics** in Streamlit. Select an incident window and a benchmark metric. Run the same benchmark again with its existing report path to add a point, then click **Refresh history**.
- **Why use it** Track changes across days and runs. Incident counts deduplicate sensor alert IDs and exclude replay and simulation records. The latest 100 runs per file-backed benchmark are retained locally. Earlier runs are available when their reports or archive were kept. Offline evaluation uses its existing run history.

## Security Performance Analytics

- **What it does** Shows three independent views. **Live** summarizes observed alerts, sampled HTTP and ESP results, and outcomes linked to live policies. **Replay** compares seven-class detector results and the three saved SERA-IDS methods. **Simulated** shows in-memory workflow outcomes and standalone recovery demo rollbacks.
- **How to use it** Open **Analytics** in React or **Security Performance Analytics** in Streamlit. Choose **Live**, **Replay**, or **Simulated**. Use the 24-hour, 7-day, or 30-day window for Live and Simulated. In either dashboard, run **Check client request** to record a completed Docker HTTP and ESP sample.
- **Why use it** Compare outcomes with their sample counts. A dash means the required measurement is missing. Sampled HTTP success describes completed probes. Use the IPsec benchmark for a controlled latency comparison. Measuring live detection time requires a known incident onset.

## Real-Time Network Topology

- **What it does** Shows Docker device state, verified client-to-server IPsec, and security evidence on the same map. The defender is shown as sharing the target server’s network namespace.
- **How to use it** Open **Topology** in React and choose **Live lab**. The view refreshes about every 10 seconds while open. Select a node to see its health, alert evidence, isolation scope, and configured links. **Sample data** shows an illustrative suspicious and isolated node without using Docker.
- **Why use it** Compare protected service availability with observed security activity. **Suspicious** comes from a recent alert attributed to an inventory device. **Isolated** indicates a matching MAC drop rule at server input. It does not indicate that Docker disconnected the device.

## Autonomous Defense Workflow

- **What it does** Connects detector triage, symbolic rule matching, the existing policy checks, digital twin projections, authorization, and simulated recovery. Each run saves a timeline and its outcome to local history.
- **How to use it** Open **Defense Workflow** in either dashboard. In React, use **Recorded lab alerts** for **Monitor Only** or choose **Saved examples** to practice the complete workflow. Try **DNS spoofing** in **Assisted** mode, pick **High latency**, run it, and click **Approve simulation**. Try **UDP flooding** in **Autonomous** mode with **Healthy connection** to see a low-impact response proceed automatically.
- **Why use it** Show which evidence supported a decision, when an operator must intervene, and how a simulated rollback restores health. A blocked projection stops the run. A projection requiring review waits for approval. Execution and rollback use in-memory state, and the probes are synthetic.

## Explainable AI Decision Comparison

- **What it shows** Recorded LLM triage, the current deterministic response preview, and SERA-IDS classification and catalog guidance for one incident. See which classifications agree, which rule IDs supported each result, and which shortlisted predicates passed.
- **How to use it** In React, open **Incidents** or load a fixture in **Saved Replay**. In Streamlit, select an incident under **Incident Evidence and Recovery**. Open **Explainable AI Decision Comparison** and click **Compare decisions**. The DNS spoofing fixture is a quick example. Choose **Run LLM triage** to request a classification for the same alert from a configured Groq or Gemini provider.
- **Why use it** See where approaches agree on the alert class and suggest different responses. **Compare decisions** uses the linked live triage record when available. An on-demand request sends the protocol and numeric observations and shows only validated classifications, confidence, and cited observations. SERA-IDS uses the local Chroma index and cached MiniLM model. Response previews and catalog guidance are read-only evidence.

## AI Decision Review and Feedback

- **What it does** Lets you assess a recorded triage classification, a policy proposal or a deterministic preview. The panel shows the incident evidence, recorded triage confidence when available and feedback on similar decisions.
- **How to use it** Replay **DNS spoofing** or select an incident under **Incident Evidence and Recovery**. Open **AI Decision Review** in the sidebar, choose an assessment and click **Save feedback**. Use **Saved reviews** to correct a verdict or **Export evidence** for a JSON summary without private notes.
- **Why use it** Distinguish a benign alert from a poor response to a real alert. Live and demonstration reviews stay separate. Ratings are local evaluation data and never authorize enforcement or retrain the model.

## Adaptive Anomaly Detection

- **What it does** Learns separate baselines for UDP/9000 packets and distinct Ethernet source MACs per second. The chart compares the latest count with its rolling median, learned limit and fixed limit. Findings are observation-only.
- **How to use it** Open **Adaptive Anomaly Detection** in the sidebar. Select **Guided example** to compare synthetic counts without Docker. Switch **Traffic measurement** between the two metrics. For live data, turn **Show replay results** off, select **Live sensor** and let the passive sensor collect 20 eligible seconds.
- **Why use it** The guided example shows how a smaller change can merit investigation. At second 40, 8 UDP packets exceed the learned limit of 4 while staying below the fixed limit of 50. The baseline changes with traffic. A flag alone does not establish an attack or trigger a defense.

## Multi-Stage Incident Correlation

- **What it does** Groups alerts from at least two detector classes that point to the same untrusted lab host within a time window. The timeline shows the source evidence, destination, peak observed severity and elapsed time.
- **How to use it** Open **Multi-Stage Incident Correlation** in the sidebar. Choose **Guided replay** to see Rogue DHCP, DNS spoofing and ICMP redirect over 12 illustrative seconds. Change **Correlation window** from 60 to 10 seconds to see the first two stages. In **Current feed**, pick a **Linked alert** and click **Open in Incident Evidence** to inspect its response.
- **Why use it** See which observations merit joint investigation and why they were linked. The panel keeps live and simulated alerts separate. A shared source is a lead, and the correlation never authorizes a defense.

## Incident Evidence and Recovery

- **What it does** Shows the selected alert, its measured value, matching rule predicates, the defender’s explanation, and linked policy and recovery events.
- **How to use it** Find **Incident Evidence and Recovery** below **Recent alerts**. Select an incident or keep **Follow latest** enabled. Open **Matched catalog rules** to see each rule ID, condition, and observed value.
- **Why use it** You can explain an incident from the observation through the response. The view identifies catalog matches, separately lists any rule IDs recorded by triage, and shows health checks or rollback when they are linked to that incident.

## Defense Impact Simulator (Digital Twin)

- **What it does** Compares the selected defense with the configured NetworkX topology. It shows targeted sources, protected hosts, removed links and projected HTTP and UDP paths. The simulator works on a copy and sends no traffic.
- **How to use it** Replay **UDP flooding**, then open **Defense Impact Simulator** from the sidebar. Compare **Defender proposal** with **Test MAC isolation**. Switch **Hypothetical source** from **red-attacker** to **victim-client**, then select **No change** to reset the projection.
- **Why use it** Demonstrate how a source-specific rate limit preserves the client’s service paths and why isolating the client would be blocked. **Not modeled** indicates missing topology evidence, including the gateway route. Use **Tunnel health** separately to verify real service and ESP traffic.

## Recovery and rollback demo

- **What it does** Runs the health verifier against a demo policy in memory. The timeline shows baseline health, the post-policy check, and rollback with a follow-up check when needed.
- **How to use it** Open **Recovery and rollback demo** from the dashboard sidebar. Pick **High latency**, **Packet loss**, or **Healthy connection** under **Post-policy probe** and select **Run recovery demo**.
- **Why use it** Show why the verifier removes a policy after a failed health check and keeps it when the check passes. The probes and recovery results are simulated. The demo requires no Docker services and keeps its results out of the live event feed.

## Learn from Failed Responses

- **What it does** Saves the recovery demo’s rollback history with the failure ID, probe evidence, and follow-up result. The repeat-case demo recommends **MONITOR_ONLY** when the same case and candidate policy match a saved rollback.
- **How to use it** Run **High latency** or **Packet loss** in **Recovery and rollback demo**. Open **Failure History** from the sidebar, select the same case under **Case to repeat**, and click **Run repeat case**.
- **Why use it** You can point to the earlier failure that changed the recommendation. History survives dashboard restarts in a local database. The repeat-case result is a preview for the recovery demo.

## Continuous tunnel health and self-healing

- **What it does** Checks the managed Docker client and server every 10 seconds while the dashboard is connected. **Protected** requires HTTP 200 and increases in both ESP packets and bytes in each direction.
- **How to use it** Turn off **Show replay results**, open **Tunnel health** and select **Check tunnel now** or **Monitor every 10 seconds**. For missing entries, choose **Restore and verify**. While monitoring, select **Arm one automatic repair** to allow a single attempt after two incomplete checks at least 10 seconds apart. Both controls default to off.
- **Why use it** Detect lost IPsec state after a lab peer restarts and show the verified recovery time. Docker errors, conflicting policies and HTTP or counter failures alone leave the configuration untouched. The displayed duration excludes detection and the confirmation interval.

## IPsec Evidence Panel

- **What it does** Shows a client-to-server HTTP result and the before-and-after ESP packet and byte counts for each direction, with the SPI and IPsec mode.
- **How to use it** Start the Docker lab and run `.venv/bin/python -m src.workload.viva_ipsec` from the project root, including after recreating either peer. Open **IPsec Evidence Panel** from the dashboard sidebar and click **Check client request**.
- **Why use it** You can show service reachability alongside kernel evidence of protected traffic. The panel reports when no ESP associations exist. The counters cover all traffic on those associations during the check.

See the [main Docker lab verification](ipsec-viva-verification.md) for measured ESP counters and rollback timings.

## Saved alert replay

- **What it does** Loads sanitized alert summaries for ICMP redirect, DNS spoofing, rogue DHCP, MAC flooding, and UDP flooding.
- **How to use it** Choose one of those scenarios in **Docker detector simulation** and click **Simulate attack**. Look for **Replay (no live traffic)** and the `REPLAY-` incident ID.
- **Why use it** You can repeat a consistent demo of the detector evidence and proposed response without generating network traffic.

## Deterministic defense previews

- **What it does** Produces validated, allowlisted mitigation plans for eligible alerts from the five newer detectors. The dashboard evaluates them in dry-run mode.
- **How to use it** Replay a scenario such as **UDP flooding** and look for the `DRY RUN` plan in **Defender preview**. For an earlier replay, select its incident and expand **Incident dry-run plan**.
- **Why use it** You can review the response and the checks that limit its scope before relying on a defense. The MAC-flood preview shows a cap on frames from unlisted MAC addresses.

## Live monitoring and detector metrics

- **What it does** Displays alerts across the seven detector classes with a topology badge, class-specific metrics, and an alert history with ATT&CK tags.
- **How to use it** Start the Docker defender with Compose and turn **Show replay results** off. Keep **Metric panel** on **Follow latest**, or pick a class and filter **Recent alerts**.
- **Why use it** You can quickly see which detector fired and inspect the measurement behind the alert. Aggregate flood alerts appear on the node that observed them.

## SERA-IDS ablation benchmark

- **What it does** Shows rule-only matching, vector top-k, and SERA-IDS side by side on the same labeled cases. The comparison covers shortlist coverage, classification, response accuracy, safety checks, and latency.
- **How to use it** Run the following command from the repository root with the project’s embedding model already cached.

  ```bash
  .venv/bin/python -m tests.sera_ablation --report logs/sera_ablation.json
  ```

  Then open **SERA-IDS ablation benchmark** near the bottom of the SOC dashboard. Select **Reload ablation report** after generating a new report.

- **Why use it** Use **Comparison metric** to switch the chart, then open **Compare by class and case** to see precision, recall, retained rules, and guard decisions for an individual case. This helps explain why the methods recommend different responses. The benchmark evaluates recommendations offline using synthetic telemetry.

## Per-class benchmark scorecard

- **What it does** Displays replay trials, recall, and detection time by class. Live remediation time appears when the log links an alert to an enforcement event.
- **How to use it** Generate the report from the repository root and open **Per-class scorecard**.

  ```bash
  .venv/bin/python tests/benchmark_suite.py --attack-classes all --trials 20 --report logs/extended_benchmark.json
  ```

- **Why use it** You can inspect detector coverage by class and point to measured results when presenting a demo.

See the [project roadmap](../../ROADMAP.md) for verification results and open milestones.

## React dashboard

- **What it does** Provides the lab overview, topology, alert investigation, adaptive baselines, correlation, decision reviews, benchmark comparison, recovery demo, and live tunnel checks alongside Streamlit.
- **How to use it** Start Flask and Vite from the [React startup guide](react-dashboard-plan.md#run-locally). In **Saved Replay**, select DNS spoofing and click **Preview response**. The result includes matched rules, the validated dry-run proposal, the impact simulator, and the feedback form. The ARP and TCP options evaluate in-memory observations.
- **How to investigate** In **Adaptive**, choose **Guided example** to compare thresholds. In **Correlation**, select **Guided replay** and a 10- or 60-second window, then select a linked alert to open the fixture. Use **Decision Reviews** to revisit persisted feedback and export evidence. Private notes stay in the local database.
- **How to verify recovery** In **Recovery**, run **High latency** and repeat the same case to see the stored rollback and monitoring recommendation. In **Tunnel**, use **Live lab** and select **Check tunnel now** or **Check client request**. Restore uses the managed Docker link and requires confirmation. The 10-second monitor can be armed explicitly for one automatic attempt while the panel is open.
- **Why use it** The React and Streamlit dashboards read the same reports and local databases, so you can choose the interface that suits your investigation or viva.
