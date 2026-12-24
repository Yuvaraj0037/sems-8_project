import duckdb

DB = duckdb.connect()

DB.execute("SET memory_limit='500MB'")
DB.execute("SET threads=1")
DB.execute("SET preserve_insertion_order=false")

candidates = [
    "6f38b861-90c4-4994-b88a-f185815f6656",
    "faf898e3-6575-47ba-aa6e-7844d61a716f",
    "e70be9c7-3371-412b-ac4e-efcfad0cf827"
]

dataset = "/home/yuvaraj/.cache/pidsmaker/datasets/optc_201"

DB.execute(f"""
CREATE OR REPLACE TEMP VIEW file_nodes AS
SELECT node_uuid, path
FROM read_parquet('{dataset}/file_node_table/*.parquet')
""")

DB.execute("""
CREATE OR REPLACE TEMP VIEW graph_edges AS
SELECT *
FROM read_csv_auto(
    'output/graph_correlation_report.csv',
    ignore_errors=true
)
""")

DB.execute("""
CREATE OR REPLACE TEMP VIEW credential_events AS
SELECT *
FROM read_csv_auto(
    'output/credential_activity_detail.csv',
    ignore_errors=true
)
""")

print("\nCANDIDATE GRAPH DESTINATION INVESTIGATION")
print("=" * 90)

for process_id in candidates:

    print("\nPROCESS UUID:", process_id)

    result = DB.execute("""
        SELECT
            g.operation,
            f.path AS destination_path,
            COUNT(*) AS event_count,
            MIN(g.timestamp) AS first_timestamp,
            MAX(g.timestamp) AS last_timestamp
        FROM graph_edges g
        LEFT JOIN file_nodes f
          ON lower(trim(g.target)) = lower(trim(f.node_uuid))
        WHERE lower(trim(g.source)) = lower(trim(?))
          AND lower(trim(g.target_type)) = 'file'
        GROUP BY g.operation, f.path
        ORDER BY event_count DESC
        LIMIT 20
    """, [process_id]).df()

    if result.empty:
        print("No matching graph file destinations.")
    else:
        print(result.to_string(index=False))

    print("\nCREDENTIAL EVENT DETAILS:")

    details = DB.execute("""
        SELECT
            operation,
            sensitive_category,
            destination_path,
            COUNT(*) AS event_count,
            MIN(timestamp_rec) AS first_timestamp,
            MAX(timestamp_rec) AS last_timestamp
        FROM credential_events
        WHERE lower(trim(process_uuid)) = lower(trim(?))
        GROUP BY operation, sensitive_category, destination_path
        ORDER BY event_count DESC
        LIMIT 15
    """, [process_id]).df()

    if details.empty:
        print("No credential details found.")
    else:
        print(details.to_string(index=False))

print("\nINVESTIGATION COMPLETED")
DB.close()
