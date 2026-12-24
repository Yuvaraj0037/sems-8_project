
import duckdb
import os

BASE = "/home/yuvaraj/.cache/pidsmaker/datasets/optc_201"
OUTPUT = "/mnt/d/SEM8/credential_detection_project/output"

os.makedirs(OUTPUT, exist_ok=True)
os.makedirs("/tmp/duckdb_optc", exist_ok=True)

con = duckdb.connect()

con.execute("SET memory_limit='700MB'")
con.execute("SET threads=1")
con.execute("SET preserve_insertion_order=false")
con.execute("SET temp_directory='/tmp/duckdb_optc'")

subjects = f"{BASE}/subject_node_table/*.parquet"
events = f"{BASE}/event_table/*.parquet"

query = f"""
SELECT
    s.node_uuid AS process_uuid,
    s.path AS process_path,
    s.cmd AS command_line,
    COUNT(*) AS total_events,
    COUNT(*) FILTER (
        WHERE e.operation = 'START'
    ) AS start_events,
    COUNT(*) FILTER (
        WHERE e.operation = 'CREATE'
    ) AS create_events,
    COUNT(*) FILTER (
        WHERE e.operation = 'WRITE'
    ) AS write_events,
    COUNT(*) FILTER (
        WHERE e.operation = 'READ'
    ) AS read_events,
    COUNT(*) FILTER (
        WHERE e.operation = 'OPEN'
    ) AS open_events,
    MIN(e.timestamp_rec) AS first_timestamp,
    MAX(e.timestamp_rec) AS last_timestamp
FROM read_parquet('{events}') e
JOIN read_parquet('{subjects}') s
    ON e.src_node = s.node_uuid
WHERE
    lower(s.path) LIKE '%qwinsta.exe%'
    OR lower(s.path) LIKE '%tasklist.exe%'
    OR lower(s.path) LIKE '%netstat.exe%'
    OR lower(s.path) LIKE '%ping.exe%'
    OR lower(s.path) LIKE '%schtasks.exe%'
    OR lower(s.path) LIKE '%reg.exe%'
    OR lower(s.path) LIKE '%taskkill.exe%'
GROUP BY
    s.node_uuid,
    s.path,
    s.cmd
ORDER BY total_events DESC
"""

try:
    df = con.execute(query).fetchdf()

    report = f"{OUTPUT}/recon_process_investigation.csv"
    df.to_csv(report, index=False)

    print("\nRECONNAISSANCE PROCESS INVESTIGATION")
    print("=" * 75)
    print("Total process records:", len(df))
    print(df.head(30).to_string(index=False))
    print("\nReport saved:", report)

except Exception as e:
    print("Investigation error:", e)

finally:
    con.close()
