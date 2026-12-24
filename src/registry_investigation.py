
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

events = f"{BASE}/event_table/*.parquet"
files = f"{BASE}/file_node_table/*.parquet"

process_uuid = "13b3d05c-91a6-4ad6-acee-5d73412f2af3"

print("\nREGISTRY PROCESS INVESTIGATION")
print("=" * 75)

query = f"""
SELECT
    e.operation,
    COALESCE(f.path, 'UNRESOLVED DESTINATION') AS destination,
    COUNT(*) AS event_count,
    MIN(e.timestamp_rec) AS first_timestamp,
    MAX(e.timestamp_rec) AS last_timestamp
FROM read_parquet('{events}') e
LEFT JOIN read_parquet('{files}') f
    ON e.dst_node = f.node_uuid
WHERE e.src_node = '{process_uuid}'
GROUP BY e.operation, f.path
ORDER BY event_count DESC
"""

try:
    df = con.execute(query).fetchdf()

    print(df.head(40).to_string(index=False))

    df.to_csv(
        f"{OUTPUT}/registry_process_investigation.csv",
        index=False
    )

    print("\nReport saved: registry_process_investigation.csv")

except Exception as e:
    print("Investigation error:", e)

finally:
    con.close()
