"""Read and compare saved offline SERA-IDS benchmark results."""

import json
from collections import Counter
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st
from jsonschema import Draft202012Validator, ValidationError

SCHEMA_PATH = Path(__file__).resolve().parents[2] / "schemas" / "SeraAblationReport-v1.json"
METHOD_LABELS = {
    "rule_only": "Rule-only",
    "vector_top_k": "Vector top-k",
    "diverse_symbolic": "SERA-IDS (diverse + symbolic)",
}
METHOD_COLORS = ["#64748b", "#2563eb", "#0f766e"]
COUNT_METRICS = {
    "Correct class in shortlist": "shortlist_class_hits",
    "Predicate-compatible match": "compatible_rule_hits",
    "Correct top-1 classification": "classification_correct",
    "Correct proposal": "proposed_response_correct",
    "Correct response after safety checks": "guarded_response_correct",
}
LATENCY_METRICS = {"p50 decision latency (ms)": "p50", "p95 decision latency (ms)": "p95"}
REPORT_COMMAND = ".venv/bin/python -m tests.sera_ablation --seed 42 --report logs/sera_ablation.json"


def load_ablation_report(path: Path) -> dict:
    """Read the versioned report and confirm that each method used the same labeled cases."""
    with path.open(encoding="utf-8") as stream:
        report = json.load(stream)
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(report)

    expected_labels = None
    for method in METHOD_LABELS:
        result = report["methods"][method]
        labels = {case["case_id"]: (case["expected_class"], case["expected_response"])
                  for case in result["cases"]}
        counts = Counter(label for label, _ in labels.values())
        summary = result["summary"]
        if (len(labels) != len(result["cases"]) or len(labels) != report["case_count"]
                or counts != report["case_class_counts"] or summary["cases"] != len(labels)
                or {label: row["cases"] for label, row in summary["per_class"].items()} != counts
                or (expected_labels is not None and labels != expected_labels)):
            raise ValueError("The three methods must report the same uniquely labeled cases.")
        expected_labels = labels
    return report


def render_ablation(report_path: Path, class_labels: dict[str, str]) -> None:
    """Display the saved comparison and its case evidence on the SOC dashboard."""
    st.subheader("SERA-IDS ablation benchmark")
    st.button("Reload ablation report")
    try:
        report = load_ablation_report(report_path)
    except FileNotFoundError:
        st.info("No saved ablation report. Run the benchmark from the repository root, then reload the report.")
        st.code(REPORT_COMMAND, language="bash")
        return
    except ValidationError as exc:
        field = ".".join(map(str, exc.absolute_path)) or "report"
        st.error(f"Invalid ablation report at {field}. {exc.message}")
        return
    except (OSError, ValueError) as exc:
        st.error(f"Could not load the ablation report. {exc}")
        return

    results = report["methods"]
    count = report["case_count"]
    st.caption(f"{count} shared cases · {report['rule_count']} rules · seed {report['seed']} · "
               f"shortlist K={report['top_k']} · SERA-IDS candidate pool P={report['pool_size']}")
    st.caption(report["evaluation_scope"])

    metric = st.selectbox("Comparison metric", list(COUNT_METRICS) + list(LATENCY_METRICS),
                          index=4, key="ablation_metric")
    if metric in LATENCY_METRICS:
        values = [results[method]["summary"]["decision_latency_ms"][LATENCY_METRICS[metric]]
                  for method in METHOD_LABELS]
        labels = [f"{value:.3f} ms" for value in values]
        axis = {"title": "Milliseconds", "rangemode": "tozero"}
    else:
        values = [results[method]["summary"][COUNT_METRICS[metric]] for method in METHOD_LABELS]
        labels = [f"{value}/{count}" for value in values]
        axis = {"title": "Cases", "range": [0, count * 1.18]}
    figure = go.Figure(go.Bar(x=list(METHOD_LABELS.values()), y=values, text=labels,
                             textposition="outside", marker_color=METHOD_COLORS,
                             hovertemplate="%{x}<br>%{text}<extra></extra>"))
    figure.update_layout(height=285, margin=dict(l=12, r=12, t=12, b=12), yaxis=axis)
    st.plotly_chart(figure, use_container_width=True, config={"displayModeBar": False})

    rows = []
    for method, label in METHOD_LABELS.items():
        summary = results[method]["summary"]
        rows.append({
            "Method": label,
            **{name: f"{summary[key]}/{count}" for name, key in COUNT_METRICS.items()},
            "Abstentions": summary["abstentions"],
            "Benign false positives": summary["benign_class_false_positives"],
            "Protected targets rejected": summary["blocked_recommendations"].get("protected_target", 0),
            "Incorrect active responses": summary["incorrect_active_responses"],
            **{name: summary["decision_latency_ms"][key] for name, key in LATENCY_METRICS.items()},
        })
    st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True, column_config={
        name: st.column_config.NumberColumn(format="%.3f") for name in LATENCY_METRICS
    })

    with st.expander("Compare by class and case"):
        labels_by_class = {**class_labels, "BENIGN_SPIKE": "Benign traffic"}
        selected_class = st.selectbox("Evaluation class", list(report["case_class_counts"]),
                                     format_func=lambda label: labels_by_class.get(label, label),
                                     key="ablation_class")
        class_rows = []
        for method, label in METHOD_LABELS.items():
            stats = results[method]["summary"]["per_class"][selected_class]
            class_rows.append({
                "Method": label,
                "Cases": stats["cases"],
                "Correct top-1": stats["top_1_correct"],
                "Precision (%)": stats["precision_pct"],
                "Recall (%)": stats["recall_pct"],
                "Correct guarded responses": stats["guarded_response_correct"],
            })
        st.dataframe(pd.DataFrame(class_rows), hide_index=True, use_container_width=True)

        case_ids = sorted(case["case_id"] for case in results["rule_only"]["cases"]
                          if case["expected_class"] == selected_class)
        selected_case = st.selectbox("Evaluation case", case_ids, key="ablation_case")
        cases = {method: next(case for case in results[method]["cases"] if case["case_id"] == selected_case)
                 for method in METHOD_LABELS}
        st.caption(f"Expected response · {cases['rule_only']['expected_response']}")
        st.dataframe(pd.DataFrame([
            {"Method": label, "Predicted class": cases[method]["predicted_class"],
             "Proposed response": cases[method]["proposed"], "Guarded response": cases[method]["response"],
             "Guard rejection": cases[method]["blocked_by"],
             "Shortlisted rules": ", ".join(cases[method]["shortlist_rule_ids"]),
             "Retained rules": ", ".join(cases[method]["retained_rule_ids"])}
            for method, label in METHOD_LABELS.items()
        ]), hide_index=True, use_container_width=True)
