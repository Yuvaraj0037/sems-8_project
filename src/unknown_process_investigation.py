
import pandas as pd
import os

BASE = "/mnt/d/SEM8/credential_detection_project"
INPUT = f"{BASE}/output/process_context_report.csv"
OUTPUT = f"{BASE}/output/unknown_process_investigation.csv"

df = pd.read_csv(INPUT)

# Select processes requiring further identification
unknown = df[
    df["process_context"] == "OTHER_PROCESS"
].copy()

# Use the actual columns in the integrated report
sort_columns = [
    col for col in [
        "anomalous_process_instances",
        "graph_edge_count",
        "evidence_source_count"
    ]
    if col in unknown.columns
]

if sort_columns:
    unknown = unknown.sort_values(
        by=sort_columns,
        ascending=False,
        na_position="last"
    )

unknown.to_csv(OUTPUT, index=False)

print("\nUNKNOWN PROCESS INVESTIGATION")
print("=" * 70)

print("Total unknown process paths:", len(unknown))

print("\nAVAILABLE COLUMNS:")
print(unknown.columns.tolist())

print("\nTOP 25 UNKNOWN PROCESSES:")

display_columns = [
    col for col in [
        "process_path",
        "evidence_source_count",
        "rule1_events",
        "rule2_events",
        "anomalous_process_instances",
        "anomaly_events",
        "graph_edge_count",
        "process_context"
    ]
    if col in unknown.columns
]

print(unknown[display_columns].head(25).to_string(index=False))

print("\nReport saved:", OUTPUT)
