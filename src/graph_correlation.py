
import duckdb
import networkx as nx
import pandas as pd
import os

BASE = "/home/yuvaraj/.cache/pidsmaker/datasets/optc_201"
OUTPUT = "/mnt/d/SEM8/credential_detection_project/output"

os.makedirs(OUTPUT, exist_ok=True)
os.makedirs("/tmp/duckdb_optc", exist_ok=True)

print("STARTING GRAPH CORRELATION")

con = duckdb.connect()

con.execute("SET memory_limit='1GB'")
con.execute("SET threads=1")
con.execute("SET preserve_insertion_order=false")
con.execute("SET temp_directory='/tmp/duckdb_optc'")

events = f"{BASE}/event_table/*.parquet"
subjects = f"{BASE}/subject_node_table/*.parquet"
files = f"{BASE}/file_node_table/*.parquet"
networks = f"{BASE}/netflow_node_table/*.parquet"

# First select a limited event sample.
# No global sorting or four-table join.
query = f"""
SELECT
    src_node,
    operation,
    dst_node,
    timestamp_rec
FROM read_parquet('{events}')
WHERE operation IN ('CREATE', 'WRITE', 'READ', 'OPEN', 'MODIFY')
LIMIT 50000
"""

print("Reading limited event sample...")

df = con.execute(query).fetchdf()

print("Events loaded:", len(df))

# Build lookup tables only for selected IDs.
source_ids = df["src_node"].dropna().unique().tolist()
destination_ids = df["dst_node"].dropna().unique().tolist()

# Use DuckDB temporary tables to avoid huge Python joins.
con.register("selected_events", df)

con.execute(f"""
CREATE TEMP TABLE selected_subjects AS
SELECT node_uuid, path
FROM read_parquet('{subjects}')
WHERE node_uuid IN (
    SELECT DISTINCT src_node FROM selected_events
)
""")

con.execute(f"""
CREATE TEMP TABLE selected_files AS
SELECT node_uuid, path
FROM read_parquet('{files}')
WHERE node_uuid IN (
    SELECT DISTINCT dst_node FROM selected_events
)
""")

con.execute(f"""
CREATE TEMP TABLE selected_networks AS
SELECT node_uuid, dst_addr, dst_port
FROM read_parquet('{networks}')
WHERE node_uuid IN (
    SELECT DISTINCT dst_node FROM selected_events
)
""")

# Retrieve only matched relationships.
result = con.execute("""
SELECT
    e.src_node,
    e.operation,
    e.dst_node,
    e.timestamp_rec,
    s.path AS process_path,
    f.path AS file_path,
    n.dst_addr,
    n.dst_port
FROM selected_events e
LEFT JOIN selected_subjects s
    ON e.src_node = s.node_uuid
LEFT JOIN selected_files f
    ON e.dst_node = f.node_uuid
LEFT JOIN selected_networks n
    ON e.dst_node = n.node_uuid
WHERE f.node_uuid IS NOT NULL
   OR n.node_uuid IS NOT NULL
""").fetchdf()

con.close()

print("Matched relationships:", len(result))

# Construct directed graph.
G = nx.MultiDiGraph()

for row in result.itertuples(index=False):

    process = row.src_node
    destination = row.dst_node

    if row.file_path is not None:

        G.add_node(
            process,
            node_type="PROCESS",
            path=row.process_path
        )

        G.add_node(
            destination,
            node_type="FILE",
            path=row.file_path
        )

        G.add_edge(
            process,
            destination,
            operation=row.operation,
            timestamp=row.timestamp_rec
        )

    elif row.dst_addr is not None:

        G.add_node(
            process,
            node_type="PROCESS",
            path=row.process_path
        )

        G.add_node(
            destination,
            node_type="NETWORK",
            address=row.dst_addr
        )

        G.add_edge(
            process,
            destination,
            operation=row.operation,
            timestamp=row.timestamp_rec
        )

print("\nGRAPH SUMMARY")
print("=" * 45)

print("Nodes:", G.number_of_nodes())
print("Edges:", G.number_of_edges())

# Export edges
edges = []

for source, target, data in G.edges(data=True):

    edges.append({
        "source": source,
        "target": target,
        "operation": data["operation"],
        "timestamp": data["timestamp"],
        "source_type": G.nodes[source]["node_type"],
        "target_type": G.nodes[target]["node_type"]
    })

report = os.path.join(
    OUTPUT,
    "graph_correlation_report.csv"
)

pd.DataFrame(edges).to_csv(report, index=False)

print("\nGraph report saved:", report)
print("GRAPH CORRELATION COMPLETED")
