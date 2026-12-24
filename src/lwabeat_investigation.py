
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
files = f"{BASE}/file_node_table/*.parquet"
networks = f"{BASE}/netflow_node_table/*.parquet"

print("LWABEAT INVESTIGATION")
print("=" * 65)

# Find LWABeat process UUIDs.
con.execute(f"""
CREATE TEMP VIEW lwabeat AS
SELECT node_uuid, path, cmd
FROM read_parquet('{subjects}')
WHERE lower(path) LIKE '%lwabeat%'
""")

# 1. Operation distribution.
print("\n1. EVENT OPERATION DISTRIBUTION")

operations = con.execute(f"""
SELECT
    e.operation,
    COUNT(*) AS event_count,
    MIN(e.timestamp_rec) AS first_timestamp,
    MAX(e.timestamp_rec) AS last_timestamp
FROM read_parquet('{events}') e
JOIN lwabeat l ON e.src_node = l.node_uuid
GROUP BY e.operation
ORDER BY event_count DESC
""").fetchdf()

print(operations.to_string(index=False))

# 2. File destinations.
print("\n2. TOP FILE DESTINATIONS")

file_results = con.execute(f"""
SELECT
    e.operation,
    f.path AS file_path,
    COUNT(*) AS event_count
FROM read_parquet('{events}') e
JOIN lwabeat l ON e.src_node = l.node_uuid
JOIN read_parquet('{files}') f
    ON e.dst_node = f.node_uuid
GROUP BY e.operation, f.path
ORDER BY event_count DESC
LIMIT 30
""").fetchdf()

print(file_results.to_string(index=False))

# 3. Network destinations.
print("\n3. NETWORK DESTINATIONS")

network_results = con.execute(f"""
SELECT
    n.src_addr,
    n.src_port,
    n.dst_addr,
    n.dst_port,
    COUNT(*) AS event_count
FROM read_parquet('{events}') e
JOIN lwabeat l ON e.src_node = l.node_uuid
JOIN read_parquet('{networks}') n
    ON e.dst_node = n.node_uuid
GROUP BY n.src_addr, n.src_port, n.dst_addr, n.dst_port
ORDER BY event_count DESC
LIMIT 20
""").fetchdf()

print(network_results.to_string(index=False))

# Save investigation results.
operations.to_csv(
    f"{OUTPUT}/lwabeat_operations.csv", index=False
)

file_results.to_csv(
    f"{OUTPUT}/lwabeat_file_activity.csv", index=False
)

network_results.to_csv(
    f"{OUTPUT}/lwabeat_network_activity.csv", index=False
)

print("\nReports saved in:", OUTPUT)

con.close()
