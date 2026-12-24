
import duckdb
import pandas as pd
import os

from sklearn.ensemble import IsolationForest

BASE = "/home/yuvaraj/.cache/pidsmaker/datasets/optc_201"
OUTPUT = "/mnt/d/SEM8/credential_detection_project/output"

os.makedirs(OUTPUT, exist_ok=True)
os.makedirs("/tmp/duckdb_optc", exist_ok=True)

events = f"{BASE}/event_table/*.parquet"
subjects = f"{BASE}/subject_node_table/*.parquet"

print("Starting DuckDB...")
print("Processing event data. Please wait.")

con = duckdb.connect()

# Control memory and CPU usage
con.execute("SET memory_limit='2GB'")
con.execute("SET threads=2")
con.execute("SET temp_directory='/tmp/duckdb_optc'")

query = f"""
SELECT
    e.src_node AS process_id,
    COALESCE(s.path, 'UNKNOWN') AS process_path,

    COUNT(*) AS total_events,

    COUNT(*) FILTER (
        WHERE e.operation = 'CREATE'
    ) AS create_count,

    COUNT(*) FILTER (
        WHERE e.operation = 'WRITE'
    ) AS write_count,

    COUNT(*) FILTER (
        WHERE e.operation = 'MODIFY'
    ) AS modify_count,

    COUNT(*) FILTER (
        WHERE e.operation = 'READ'
    ) AS read_count,

    COUNT(*) FILTER (
        WHERE e.operation = 'OPEN'
    ) AS open_count,

    COUNT(*) FILTER (
        WHERE e.operation = 'DELETE'
    ) AS delete_count,

    COUNT(DISTINCT e.operation) AS operation_types

FROM read_parquet('{events}') e

LEFT JOIN read_parquet('{subjects}') s
    ON e.src_node = s.node_uuid

GROUP BY e.src_node, s.path
"""

print("Aggregating process activity...")

df = con.execute(query).fetchdf()

con.close()

print("Aggregation completed.")
print("Process groups:", len(df))

features = [
    "total_events",
    "create_count",
    "write_count",
    "modify_count",
    "read_count",
    "open_count",
    "delete_count",
    "operation_types"
]

X = df[features].fillna(0)

print("Training Isolation Forest...")

model = IsolationForest(
    n_estimators=100,
    contamination=0.02,
    random_state=42,
    n_jobs=2
)

df["anomaly_result"] = model.fit_predict(X)
df["anomaly_score"] = model.decision_function(X)

df["status"] = df["anomaly_result"].map({
    -1: "ANOMALOUS",
     1: "NORMAL"
})

report = os.path.join(
    OUTPUT,
    "isolation_forest_report.csv"
)

df.to_csv(report, index=False)

print("\nISOLATION FOREST RESULTS")
print("=" * 55)

print("Total process groups:", len(df))
print("\nClassification summary:")
print(df["status"].value_counts())

print("\nTop anomaly candidates:")

print(
    df[df["status"] == "ANOMALOUS"]
    .sort_values("anomaly_score")
    [["process_path", "total_events", "anomaly_score"]]
    .head(15)
    .to_string(index=False)
)

print("\nReport saved:", report)
