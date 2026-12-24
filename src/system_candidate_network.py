import duckdb

DATA = "/home/yuvaraj/.cache/pidsmaker/datasets/optc_201"

candidate = "6f38b861-90c4-4994-b88a-f185815f6656"

con = duckdb.connect()
con.execute("SET memory_limit='700MB'")
con.execute("SET threads=1")
con.execute("SET preserve_insertion_order=false")

con.execute(f"""
CREATE VIEW events AS
SELECT *
FROM read_parquet('{DATA}/event_table/*.parquet')
""")

con.execute(f"""
CREATE VIEW network AS
SELECT *
FROM read_parquet('{DATA}/netflow_node_table/*.parquet')
""")

result = con.execute("""
SELECT
    e.operation,
    n.src_addr,
    n.src_port,
    n.dst_addr,
    n.dst_port,
    COUNT(*) AS event_count,
    MIN(e.timestamp_rec) AS first_timestamp,
    MAX(e.timestamp_rec) AS last_timestamp

FROM events e

JOIN network n
    ON e.dst_node = n.node_uuid
   AND TRY_CAST(e.dst_index_id AS BIGINT) = n.index_id

WHERE lower(e.src_node) = lower(?)

GROUP BY
    e.operation,
    n.src_addr,
    n.src_port,
    n.dst_addr,
    n.dst_port

ORDER BY event_count DESC
LIMIT 30
""", [candidate]).df()

print("\nSYSTEM PROCESS NETWORK ACTIVITY")
print("=" * 100)

if result.empty:
    print("No network activity found with exact destination index matching.")
else:
    print(result.to_string(index=False))

con.close()
