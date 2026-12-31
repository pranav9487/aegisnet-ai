# AegisNet-AI viva walkthrough

Use `master`. The latest rehearsal ran on `ad50f9d`. Start with the saved DNS incident for playback and failover, then show rule review, the forecast backtest, and the two Docker checks. The earlier demo sequence is available below.

## Before the viva

1. In separate Ubuntu WSL terminals, start the Flask API, React, and Streamlit. Run the Python commands from the repository root.

   ```bash
   .venv/bin/python -m flask --app src.ui.dashboard_api run --host 127.0.0.1 --port 8000
   ```

   ```bash
   cd frontend
   npm run dev
   ```

   ```bash
   .venv/bin/python -m streamlit run src/ui/dashboard.py
   ```

   Open [React](http://localhost:5173/) and [Streamlit](http://localhost:8501/).

2. Confirm Docker Desktop is running and `docker compose ps` shows `victim-client` and `target-server` running. Restore and check the main lab’s IPsec setup from the repository root. Rerun the command if either Docker peer is recreated.

   ```bash
   .venv/bin/python -m src.workload.viva_ipsec
   ```

3. Keep the existing local SERA-IDS index and cached MiniLM model available. For rule-review demonstrations, set `AEGIS_REVIEWS_FILE` and `AEGIS_SERA_KNOWLEDGE_FILE` to the same pair of temporary database paths in the Flask and Streamlit terminals before starting them.
4. For live LLM triage, configure both provider keys in local `.env`. To deliberately demonstrate failover, start Flask and Streamlit with the process-local setting `GROQ_MODEL=aegisnet-viva-unavailable-model`. Afterward, restart both with their usual settings so Groq Qwen is primary again.

**Opening line** — “I’ll use saved evidence to trace the defender’s decisions, then use Docker to verify service access and protected traffic.”

## 1. Security Incident Timeline and Forensic Playback

| Dashboard | What to click |
| --- | --- |
| React | **Saved Replay → Scenario → DNS spoofing → Preview response**. Scroll to **Security Incident Timeline and Forensic Playback**. |
| Streamlit | Under **Docker detector simulation**, choose **DNS spoofing** and click **Simulate attack**. Confirm **Show replay results** is on. In **Incident Evidence and Recovery**, select the DNS incident and expand **Security Incident Timeline and Forensic Playback**. |

1. Click **Play** and let `REPLAY-DNS-01` advance through **Detector alert**, **Matched catalog rules**, and **Dry-run response**.
2. Use **Previous step** or the **Playback position** slider to revisit the alert. Show the recorded UTC timestamp and the reported endpoint highlighted in the configured topology. Use **Filter by stage → Dry-run response** and point out its evidence label. **Download playback evidence** exports the full redacted JSON snapshot.

**Say** — “The detector alert comes from the saved incident. The rule matches come from the current catalog and the response is a dry run. A live incident can also show linked enforcement and recovery records when those events were captured.”

## 2. AI Reliability and Automatic Provider Failover

1. Keep the DNS fixture selected in each dashboard. In **Explainable AI Decision Comparison**, click **Run LLM triage**. In Streamlit, expand that section first.
2. With the unavailable Groq model configured for the demo, look for **On-demand triage · Gemini** and **DNS spoofing**. Then show the process’s provider status.

   | Dashboard | Where to check |
   | --- | --- |
   | React | **Analytics → AI provider status** |
   | Streamlit | **Security Performance Analytics → AI provider status** |

3. Point to **Last route · Gemini**, the Groq **Model or endpoint unavailable** status, and the accepted Gemini request. Each dashboard reports requests from its own backend process. A normal startup uses Groq first, so the status will show Groq when that request succeeds.

**Say** — “The primary provider failed to serve the model. Gemini returned a valid classification for the same saved evidence. If both providers fail, the defender uses deterministic triage. The comparison panel still shows the independent deterministic result.”

## 3. Self-Improving SERA-IDS Knowledge Base

1. In the rehearsal databases, load **MAC flooding** using the saved replay controls above. For `REPLAY-MAC-01`, choose the **Deterministic preview** decision in the incident’s review form, select **False positive**, and click **Save feedback**. This is a synthetic rehearsal verdict. Use the same process on `REPLAY-DNS-01` to prepare the rejection example.
2. In React, click **SERA-IDS Knowledge Base** in the navigation. In Streamlit, click **SERA-IDS Knowledge Base** in the sidebar. Select the MAC review and matching rule `EXP-062`, then click **Propose revision → Evaluate revision**.
3. Show **Evaluation passed** and **20 → 20** correct classifications across **29 labeled cases**. In React, check **Confirm approval** and click **Approve revision**. In Streamlit, refresh the page or reopen the panel and select the revision marked **Active**. Check **Confirm rollback** and click **Roll back revision**. Use **Refresh knowledge base** in React to show **Rolled back**.
4. If time allows, evaluate the DNS review against `EXP-064`. The rehearsal showed **20 → 19** correct classifications and **Evaluation blocked approval**.

**Say** — “Feedback proposes a narrower predicate. Evaluation checks the candidate against the current catalog before a human can activate it. An approved revision affects SERA-IDS Decision Comparison, and rollback restores the previous version.”

## 4. Predictive Threat Intelligence

| Dashboard | What to click |
| --- | --- |
| React | **Analytics → Predictive threat intelligence** |
| Streamlit | **Security Performance Analytics → Predictive threat intelligence** |

1. Set **Forecast scope** to **Lab-wide** and point to **Historical forecast**. Open **Held-out predictions** and show the two rows with **Alert recorded**.
2. In the rehearsal, the holdout covered **December 16–27, 2026 UTC**, after **23 training days**. On December 24 the estimated probability was **9.1%**. On December 27 it was **27.3%**. Both fell below the fixed **35%** threshold, so the run produced **zero warnings and two missed alert days**.
3. Point to the **0.132** Brier score and **0.139** baseline score. The Brier score measures probability error across all 12 held-out days. The warning result measures what happened after applying the threshold.

**Say** — “The probability score was slightly better than the training base-rate baseline on this small holdout. The threshold still missed both alert days. This is exploratory evidence from the recorded log. A day with no recorded alert has unknown sensor coverage.”

## 5. Defense Effectiveness Verification

| Dashboard | What to click |
| --- | --- |
| React | **Analytics → Defense effectiveness → Run defense verification** |
| Streamlit | **Security Performance Analytics → Defense effectiveness → Run defense verification** |

Run one dashboard at a time and wait for **Defense effectiveness verified** before starting the other. Show the **Before filter**, **Filter active**, and **After removal** rows, then show the filter packet hits and both ESP directions. In the rehearsal, the protected client returned HTTP 200 through all three phases. The test client timed out only while the filter was active, and the filter recorded one packet hit in each run.

**Say** — “These were benign HTTP requests in a disposable Docker lab. The kernel counter supports the test-client drop, and the protected client stayed reachable while ESP counters increased. Both clients returned HTTP 200 after filter removal.”

## Main Docker lab IPsec evidence

1. In React, open **Tunnel → Check client request**. In Streamlit, turn off **Show replay results**, open **IPsec Evidence Panel**, and click **Check client request**.
2. Point to HTTP 200, then show **Packets Δ** and **Bytes Δ** for both directions. The latest restored main-lab checks on December 31, 2026 produced these readings.

   | Dashboard | HTTP result | Client → Server | Server → Client |
   | --- | --- | --- | --- |
   | React | HTTP 200 in 2.85 ms | +5 ESP packets, +248 bytes | +5 ESP packets, +335 bytes |
   | Streamlit | HTTP 200 in 1.02 ms | +6 ESP packets, +280 bytes | +6 ESP packets, +367 bytes |

**Say** — “HTTP 200 confirms the server answered the client. Positive packet and byte deltas in both directions show that ESP traffic used the two associations during the measurement. These are aggregate counters, so matching background traffic can contribute to the deltas.”

If you see HTTP 200 with empty associations or no ESP growth, rerun the restore command and check again. Keep the [recorded Docker IPsec and rollback verification notes](ipsec-viva-verification.md) available for the earlier experiment and its timing.

## Earlier demo sequence

Allow about seven minutes for these optional demonstrations. If the **SERA-IDS ablation benchmark** report is missing, generate it with the cached embedding model and click **Reload ablation report**.

```bash
.venv/bin/python -m tests.sera_ablation --seed 42 --report logs/sera_ablation.json
```

### 1. Incident Evidence and Recovery · 1 minute

1. In **Docker detector simulation**, open **Scenario**, pick **UDP flooding**, and click **Simulate attack**. The dashboard switches to **Show replay results** and displays **Replay (no live traffic)**.
2. Scroll below **Recent alerts** to **Incident Evidence and Recovery**. Leave **Incident** on **Follow latest**, or pick the UDP replay by its incident ID if another result is selected.
3. Point to **Alert evidence**, then open **Matched catalog rules**. Show the observed **51 UDP packets/s** against the **50 packets/s** threshold for UDP port **9000**. Point to **Defender decision**, then open **Incident dry-run plan** and show the `DRY RUN` label.
4. Point to **Recovery and follow-up**. Explain that the view displays linked enforcement and health events when available. The saved replay shows the proposed response.

**Say** — “This saved alert exceeded our configured rate threshold. The dashboard shows the catalog predicates that match the alert and the defender’s proposed rate limit for eligible lab sources. The replay sends no network traffic, and the policy preview applies no rules.”

### 2. SERA-IDS ablation benchmark · 1½ minutes

1. Scroll to [SERA-IDS ablation benchmark](http://localhost:8501/#sera-ids-ablation-benchmark). Point out that all three methods used the same **29 synthetic evaluation cases** and the same **80-rule catalog**. The cases cover seven attack classes and benign traffic.
2. Set **Comparison metric** to **Correct class in shortlist**. Compare **Rule-only 29/29**, **Vector top-k 25/29**, and **SERA-IDS 29/29**.
3. Switch to **Correct response after safety checks**. The recorded results are **29/29**, **28/29**, and **19/29** in the same order. Switch to **p95 decision latency (ms)** if asked about cost. The values come from the loaded report and can vary between runs.
4. Expand **Compare by class and case**. Under **Evaluation class**, choose **UDP flooding**. Under **Evaluation case**, choose `udp-attributed-high-entropy`. The expected response is `RATE_LIMIT`. Show that Rule-only and Vector top-k propose it and SERA-IDS abstains.

**Say** — “Rule-only checks predicates across the catalog. Vector top-k ranks by similarity. SERA-IDS retrieves a larger pool, builds a class-diverse shortlist, then screens its rules using predicates. Here, SERA-IDS found the right class in more shortlists than vector alone, but abstained on ten cases after verification. Rule-only gave the most correct recommendations on this synthetic set.”

### 3. Recovery and rollback demo · 1 minute

1. Click **Recovery and rollback demo** in the dashboard sidebar.
2. Under **Post-policy probe**, choose **High latency** and click **Run recovery demo**.
3. Walk down the timeline. The baseline check passes at **42 ms**, the demo policy is applied in memory, the post-policy check fails at **2,500 ms** against a **2,000 ms** rollback threshold, and **Automatic rollback** clears the demo policy. The follow-up passes at **42 ms**.
4. Point to the **Failure signature captured for this run** line. Keep the failure ID for the next step. If asked for a healthy case, choose **Healthy connection** and rerun. The **55 ms** check passes and the demo policy stays active.

**Say** — “This uses the verifier’s rollback decision with synthetic probes and an in-memory policy. The timeline shows what caused the rollback and the follow-up that confirms simulated recovery.”

### 4. Learn from Failed Responses · 1 minute

1. Click **Failure History** in the sidebar. Find the **High latency** entry you just created. Show its **Failure ID**, **Probe evidence**, and passing **Follow-up**.
2. Under **Case to repeat**, choose **High latency** and click **Run repeat case**. Point to **MONITOR_ONLY recommended** and the explanation citing the same failure ID.
3. Choose **Healthy connection** under **Case to repeat** and click **Run repeat case** again. The preview reports **No matching rollback for this case and policy**.

**Say** — “The repeat-case preview matches the case and candidate policy against saved rollback records. It recommends monitoring for the matching case and names the earlier failure that influenced that recommendation. This is deterministic demo memory.”

### 5. IPsec Evidence Panel and measured Docker rollback · 2 minutes

1. If **Show replay results** is on, turn it off to return the main feed to **Live network monitoring**. Click **IPsec Evidence Panel** in the sidebar.
2. With both Docker peers running, click **Check client request**. Point to the HTTP status and latency. The request is a benign GET from `victim-client` at `172.28.0.10` to `target-server` at `172.28.0.20:8080`.
3. With active ESP associations, show **Packets Δ** and **Bytes Δ** for **Client → Server** and **Server → Client**. If the panel says **No ESP security associations were observed for the lab pair**, explain that HTTP 200 confirms reachability and open the recorded Docker verification notes to show the protected run.
4. Use the latest readings in **Main Docker lab IPsec evidence** above.
5. Explain the controlled rollback from the notes. The injected **2,500 ms** probe reading triggered the **2,000 ms** threshold. Removing the temporary IPsec entries took **417.685 ms**. The first dedicated HTTP 200 arrived **565.593 ms after rollback started**, including Docker command overhead. All **22** benign probes succeeded, including **4** during rollback, at a nominal **100 ms** sampling interval. A final check confirmed empty XFRM tables on both peers and another HTTP 200.

**Say** — “HTTP 200 confirms the service responded. The before-and-after ESP counters show protected traffic on both associations during the check. They are aggregate counters, so other matching traffic can contribute. In the controlled rollback, the trigger was synthetic and the cleanup and requests were real. The 566 ms value is time to a verified response. We observed no interruption at our sampling interval.”

**Closing line** — “The dashboard traces the evidence behind a response, the benchmark measures its trade-offs, and the Docker lab checks whether the service remains reachable.”

For exact timings and the measurement scope, keep the [Docker IPsec and rollback verification notes](ipsec-viva-verification.md) and [roadmap verification](../../ROADMAP.md#main-docker-lab-ipsec-and-rollback-verification) handy.
