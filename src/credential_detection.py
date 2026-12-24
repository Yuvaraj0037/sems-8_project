
import duckdb
import os

BASE = os.path.expanduser(
    "~/.cache/pidsmaker/datasets/optc_201"
)

OUTPUT = "/mnt/d/SEM8/credential_detection_project/output"

os.makedirs(OUTPUT, exist_ok=True)

con = duckdb.connect()

events = f"{BASE}/event_table/*.parquet"
files = f"{BASE}/file_node_table/*.parquet"
subjects = f"{BASE}/subject_node_table/*.parquet"

query = f"""
SELECT
    e.operation,
    COALESCE(s.path, 'UNKNOWN') AS process_path,
    f.path AS file_path,
    COUNT(*) AS event_count,
    COUNT(DISTINCT f.node_uuid) AS distinct_files

FROM read_parquet('{events}') e

JOIN read_parquet('{files}') f
    ON e.dst_node = f.node_uuid

LEFT JOIN read_parquet('{subjects}') s
    ON e.src_node = s.node_uuid

WHERE
    lower(f.path) LIKE '%/credentials%'
    OR lower(f.path) LIKE '%/config/sam'
    OR lower(f.path) LIKE '%/config/security'

GROUP BY
    e.operation,
    s.path,
    f.path

ORDER BY event_count DESC
"""

df = con.execute(query).fetchdf()

# Preliminary evidence classification.
# These are investigation priorities, not attack verdicts.

def classify(row):
    process = row["process_path"].lower()
    operation = row["operation"]

    if process == "unknown":
        return "NEEDS_INVESTIGATION", 1

    if "lsass.exe" in process or process == "system":
        return "EXPECTED_SYSTEM_ACTIVITY_REVIEW", 0

    if "winlogon.exe" in process:
        return "EXPECTED_SYSTEM_ACTIVITY_REVIEW", 0

    if operation in ("READ", "OPEN", "WRITE", "CREATE", "MODIFY"):
        return "UNEXPECTED_PROCESS_REVIEW", 2

    return "LOW_PRIORITY", 0


df[["classification", "risk_score"]] = df.apply(
    lambda row: classify(row),
    axis=1,
    result_type="expand"
)

output_file = os.path.join(
    OUTPUT,
    "credential_activity_report.csv"
)

df.to_csv(output_file, index=False)

print("\nCREDENTIAL ACTIVITY DETECTION")
print("=" * 60)

print("Total grouped records:", len(df))
print("\nClassification summary:")
print(df["classification"].value_counts())

print("\nReport saved to:")
print(output_file)

con.close()

