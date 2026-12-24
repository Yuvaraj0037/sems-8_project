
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

network = f"{BASE}/netflow_node_table/*.parquet"
events = f"{BASE}/event_table/*.parquet"
subjects = f"{BASE}/subject_node_table/*.parquet"

print("\n1. NETWORK DESTINATION DETAILS")
print("=" * 70)

query = f"""
SELECT
    node_uuid,
    src_addr,
    src_port,
    dst_addr,
    dst_port
FROM read_parquet('{network}')
WHERE dst_addr = '10.50.5.10'
  AND dst_port = '9092'
LIMIT 20
"""

try:
    result = con.execute(query).fetchdf()
    print(result.to_string(index=False))
except Exception as e:
    print("Network details query failed:", e)

print("\n2. PROCESS ATTRIBUTION")
print("=" * 70)

query = f"""
SELECT
    COALESCE(s.path, 'UNKNOWN') AS process_path,
    e.operation,
    COUNT(*) AS event_count
FROM read_parquet('{events}') e
JOIN read_parquet('{network}') n
    ON e.dst_node = n.node_uuid
LEFT JOIN read_parquet('{subjects}') s
    ON e.src_node = s.node_uuid
WHERE n.dst_addr = '10.50.5.10'
  AND n.dst_port = '9092'
GROUP BY s.path, e.operation
ORDER BY event_count DESC
LIMIT 30
"""

try:
    result = con.execute(query).fetchdf()
    print(result.to_string(index=False))
    result.to_csv(
        f"{OUTPUT}/network_process_attribution.csv",
        index=False
    )
except Exception as e:
    print("Process attribution query failed:", e)

con.close()

print("\nNETWORK INVESTIGATION COMPLETED")
