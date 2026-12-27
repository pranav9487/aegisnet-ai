# AegisNet-AI viva walkthrough

Allow about **7 minutes**. Keep the dashboard and the [Docker verification notes](ipsec-viva-verification.md) open. Start with a saved alert, compare the retrieval methods, demonstrate rollback and failure memory, then finish with real Docker evidence.

## Before the viva

1. In Ubuntu WSL, open the AegisNet-AI checkout on `new-att`. Start Streamlit from the repository root if it is closed.

   ```bash
   .venv/bin/python -m streamlit run src/ui/dashboard.py
   ```

2. Open the [SOC Dashboard](http://localhost:8501). Check that **SERA-IDS ablation benchmark** shows the saved report. If it is missing, generate it before the presentation with the embedding model already cached, then click **Reload ablation report**.

   ```bash
   .venv/bin/python -m tests.sera_ablation --seed 42 --report logs/sera_ablation.json
   ```

3. For the live IPsec panel, start Docker Desktop and use `docker compose ps` to check that `victim-client` and `target-server` are running. Run this from the project root before presenting, and rerun it after either peer is recreated.

   ```bash
   .venv/bin/python -m src.workload.viva_ipsec
   ```

   The command restores the viva ESP transport link on TCP port 8080 when needed, then checks for **HTTP 200** and positive packet and byte deltas in both directions. A healthy setup is reused. If the command reports an overlapping IPsec configuration, keep that configuration and use the recorded Docker results for the walkthrough. The first four features work with Streamlit alone.

**Opening line** — “I’ll show what the detector observed, how the defender explains its response, and how we verify the outcome.”

## 1. Incident Evidence and Recovery · 1 minute

1. In **Docker detector simulation**, open **Scenario**, pick **UDP flooding**, and click **Simulate attack**. The dashboard switches to **Show replay results** and displays **Replay (no live traffic)**.
2. Scroll below **Recent alerts** to **Incident Evidence and Recovery**. Leave **Incident** on **Follow latest**, or pick the UDP replay by its incident ID if another result is selected.
3. Point to **Alert evidence**, then open **Matched catalog rules**. Show the observed **51 UDP packets/s** against the **50 packets/s** threshold for UDP port **9000**. Point to **Defender decision**, then open **Incident dry-run plan** and show the `DRY RUN` label.
4. Point to **Recovery and follow-up**. Explain that the view displays linked enforcement and health events when available. The saved replay shows the proposed response.

**Say** — “This saved alert exceeded our configured rate threshold. The dashboard shows the catalog predicates that match the alert and the defender’s proposed rate limit for eligible lab sources. The replay sends no network traffic, and the policy preview applies no rules.”

## 2. SERA-IDS ablation benchmark · 1½ minutes

1. Scroll to [SERA-IDS ablation benchmark](http://localhost:8501/#sera-ids-ablation-benchmark). Point out that all three methods used the same **29 synthetic evaluation cases** and the same **80-rule catalog**. The cases cover seven attack classes and benign traffic.
2. Set **Comparison metric** to **Correct class in shortlist**. Compare **Rule-only 29/29**, **Vector top-k 25/29**, and **SERA-IDS 29/29**.
3. Switch to **Correct response after safety checks**. The recorded results are **29/29**, **28/29**, and **19/29** in the same order. Switch to **p95 decision latency (ms)** if asked about cost. The values come from the loaded report and can vary between runs.
4. Expand **Compare by class and case**. Under **Evaluation class**, choose **UDP flooding**. Under **Evaluation case**, choose `udp-attributed-high-entropy`. The expected response is `RATE_LIMIT`. Show that Rule-only and Vector top-k propose it and SERA-IDS abstains.

**Say** — “Rule-only checks predicates across the catalog. Vector top-k ranks by similarity. SERA-IDS retrieves a larger pool, builds a class-diverse shortlist, then screens its rules using predicates. Here, SERA-IDS found the right class in more shortlists than vector alone, but abstained on ten cases after verification. Rule-only gave the most correct recommendations on this synthetic set.”

## 3. Recovery and rollback demo · 1 minute

1. Click **Recovery and rollback demo** in the dashboard sidebar.
2. Under **Post-policy probe**, choose **High latency** and click **Run recovery demo**.
3. Walk down the timeline. The baseline check passes at **42 ms**, the demo policy is applied in memory, the post-policy check fails at **2,500 ms** against a **2,000 ms** rollback threshold, and **Automatic rollback** clears the demo policy. The follow-up passes at **42 ms**.
4. Point to the **Failure signature captured for this run** line. Keep the failure ID for the next step. If asked for a healthy case, choose **Healthy connection** and rerun. The **55 ms** check passes and the demo policy stays active.

**Say** — “This uses the verifier’s rollback decision with synthetic probes and an in-memory policy. The timeline shows what caused the rollback and the follow-up that confirms simulated recovery.”

## 4. Learn from Failed Responses · 1 minute

1. Click **Failure History** in the sidebar. Find the **High latency** entry you just created. Show its **Failure ID**, **Probe evidence**, and passing **Follow-up**.
2. Under **Case to repeat**, choose **High latency** and click **Run repeat case**. Point to **MONITOR_ONLY recommended** and the explanation citing the same failure ID.
3. Choose **Healthy connection** under **Case to repeat** and click **Run repeat case** again. The preview reports **No matching rollback for this case and policy**.

**Say** — “The repeat-case preview matches the case and candidate policy against saved rollback records. It recommends monitoring for the matching case and names the earlier failure that influenced that recommendation. This is deterministic demo memory.”

## 5. IPsec Evidence Panel and measured Docker rollback · 2 minutes

1. If **Show replay results** is on, turn it off to return the main feed to **Live network monitoring**. Click **IPsec Evidence Panel** in the sidebar.
2. With both Docker peers running, click **Check client request**. Point to the HTTP status and latency. The request is a benign GET from `victim-client` at `172.28.0.10` to `target-server` at `172.28.0.20:8080`.
3. With active ESP associations, show **Packets Δ** and **Bytes Δ** for **Client → Server** and **Server → Client**. If the panel says **No ESP security associations were observed for the lab pair**, explain that HTTP 200 confirms reachability and open the recorded Docker verification notes to show the protected run.
4. Show the recorded evidence. The dashboard returned **HTTP 200 in 1.21 ms** and showed counter growth in both directions. A separate request with the same collector returned **HTTP 200 in 1.133 ms** and captured the following changes.

   | Direction | ESP packets | ESP bytes |
   | --- | ---: | ---: |
   | Client → Server | 5 → 10 (+5) | 315 → 563 (+248) |
   | Server → Client | 5 → 10 (+5) | 335 → 670 (+335) |

5. Explain the controlled rollback from the notes. The injected **2,500 ms** probe reading triggered the **2,000 ms** threshold. Removing the temporary IPsec entries took **417.685 ms**. The first dedicated HTTP 200 arrived **565.593 ms after rollback started**, including Docker command overhead. All **22** benign probes succeeded, including **4** during rollback, at a nominal **100 ms** sampling interval. A final check confirmed empty XFRM tables on both peers and another HTTP 200.

**Say** — “HTTP 200 confirms the service responded. The before-and-after ESP counters show protected traffic on both associations during the check. They are aggregate counters, so other matching traffic can contribute. In the controlled rollback, the trigger was synthetic and the cleanup and requests were real. The 566 ms value is time to a verified response. We observed no interruption at our sampling interval.”

**Closing line** — “The dashboard traces the evidence behind a response, the benchmark measures its trade-offs, and the Docker lab checks whether the service remains reachable.”

For exact timings and the measurement scope, keep the [Docker IPsec and rollback verification notes](ipsec-viva-verification.md) and [roadmap verification](../../ROADMAP.md#main-docker-lab-ipsec-and-rollback-verification) handy.
