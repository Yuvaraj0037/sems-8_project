
import duckdb
import os

BASE = "/home/yuvaraj/.cache/pidsmaker/datasets/optc_201"
OUTPUT = "/mnt/d/SEM8/credential_detection_project/output"

os.makedirs("/tmp/duckdb_optc", exist_ok=True)

con = duckdb.connect()
con.execute("SET memory_limit='2GB'")
con.execute("SET threads=2")
con.execute("SET temp_directory='/tmp/duckdb_optc'")

events = f"{BASE}/event_table/*.parquet"
subjects = f"{BASE}/subject_node_table/*.parquet"

# Investigate selected processes, not every process.
query = f"""
WITH selected AS (
    SELECT
        node_uuid,
        path,
        cmd
    FROM read_parquet('{subjects}')
    WHERE lower(path) LIKE '%lsass.exe%'
       OR lower(path) LIKE '%winlogon.exe%'
       OR lower(path) LIKE '%svchost.exe%'
       OR lower(path) LIKE '%cmd.exe%'
       OR lower(path) LIKE '%powershell.exe%'
       OR lower(path) LIKE '%wmiprvse.exe%'
       OR lower(path) LIKE '%lwabeat.exe%'
       OR lower(path) LIKE '%python.exe%'
),

activity AS (
    SELECT
        e.src_node AS process_id,
        s.path AS process_path,
        s.cmd AS command_line,

        COUNT(*) AS total_events,

        COUNT(*) FILTER (
            WHERE e.operation = 'CREATE'
        ) AS create_events,

        COUNT(*) FILTER (
            WHERE e.operation = 'WRITE'
        ) AS write_events,

        COUNT(*) FILTER (
            WHERE e.operation = 'MODIFY'
        ) AS modify_events,

        COUNT(*) FILTER (
            WHERE e.operation = 'READ'
        ) AS read_events,

        COUNT(*) FILTER (
            WHERE e.operation = 'OPEN'
        ) AS open_events,

        MIN(e.timestamp_rec) AS first_timestamp,
        MAX(e.timestamp_rec) AS last_timestamp

    FROM read_parquet('{events}') e

    INNER JOIN selected s
        ON e.src_node = s.node_uuid

    GROUP BY
        e.src_node,
        s.path,
        s.cmd
)

SELECT *
FROM activity
ORDER BY total_events DESC
"""

print("INVESTIGATING SELECTED PROCESS INSTANCES")
print("=" * 65)

df = con.execute(query).fetchdf()

report = f"{OUTPUT}/process_instance_investigation.csv"
df.to_csv(report, index=False)

print("Process instances:", len(df))
print("\nProcess summary:")
print(
    df.groupby("process_path")["process_id"]
      .count()
      .sort_values(ascending=False)
      .to_string()
)

print("\nReport saved:", report)

con.close()
