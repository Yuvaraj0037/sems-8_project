
import duckdb
import os

BASE = "/home/yuvaraj/.cache/pidsmaker/datasets/optc_201"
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
    s.cmd AS command_line,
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
    OR lower(f.path) LIKE '%/config/sam%'
    OR lower(f.path) LIKE '%/config/security%'

GROUP BY
    e.operation,
    s.path,
    s.cmd,
    f.path
"""

df = con.execute(query).fetchdf()

def detect(row):
    process = row["process_path"].lower()
    command = str(row["command_line"]).lower()
    operation = row["operation"]

    score = 0
    reasons = []

    # Expected Windows identities are not automatically suspicious.
    if process in ("system", "unknown"):
        reasons.append("System or unidentified process")
    elif "lsass.exe" in process or "winlogon.exe" in process:
        reasons.append("Recognized Windows security process")
    else:
        score += 2
        reasons.append("Other process accessed sensitive path")

    # Missing command line means evidence is incomplete.
    if command == "none":
        reasons.append("Command line unavailable")

    # Record operations for investigation.
    if operation in ("CREATE", "WRITE", "MODIFY"):
        reasons.append("Credential-related file modification")

    if operation in ("READ", "OPEN"):
        score += 1
        reasons.append("Credential-related file read/open event")

    if score >= 2:
        status = "INVESTIGATE"
    else:
        status = "INSUFFICIENT_SUSPICIOUS_EVIDENCE"

    return score, status, "; ".join(reasons)


results = df.apply(detect, axis=1, result_type="expand")

df["risk_score"] = results[0]
df["status"] = results[1]
df["reason"] = results[2]

report = os.path.join(
    OUTPUT, "credential_detection_v2.csv"
)

df.to_csv(report, index=False)

print("\nIMPROVED CREDENTIAL ACTIVITY ANALYSIS")
print("=" * 60)
print("Total records:", len(df))
print("\nStatus summary:")
print(df["status"].value_counts())
print("\nSaved report:", report)

con.close()
