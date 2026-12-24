import duckdb

DATA = "/home/yuvaraj/.cache/pidsmaker/datasets/optc_201"

candidates = [
    "6f38b861-90c4-4994-b88a-f185815f6656",
    "faf898e3-6575-47ba-aa6e-7844d61a716f",
    "e70be9c7-3371-412b-ac4e-efcfad0cf827"
]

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
CREATE VIEW files AS
SELECT *
FROM read_parquet('{DATA}/file_node_table/*.parquet')
""")

print("\nDESTINATION INDEX VALIDATION")
print("=" * 85)

summary = con.execute("""
SELECT
    e.src_node AS process_uuid,
    COUNT(*) AS total_events,

    COUNT(f.node_uuid) AS uuid_matches,

    COUNT(
        CASE
            WHEN TRY_CAST(e.dst_index_id AS BIGINT) = f.index_id
            THEN 1
        END
    ) AS exact_index_matches,

    COUNT(
        CASE
            WHEN f.node_uuid IS NOT NULL
             AND TRY_CAST(e.dst_index_id AS BIGINT) != f.index_id
            THEN 1
        END
    ) AS index_mismatches,

    COUNT(
        CASE
            WHEN f.node_uuid IS NULL
            THEN 1
        END
    ) AS unmatched_destinations

FROM events e

LEFT JOIN files f
    ON e.dst_node = f.node_uuid

WHERE lower(e.src_node) IN (SELECT unnest(?))

GROUP BY e.src_node
ORDER BY e.src_node
""", [candidates]).df()

print(summary.to_string(index=False))

print("\nSAMPLE INDEX MISMATCHES")
print("=" * 85)

mismatches = con.execute("""
SELECT
    e.src_node,
    e.operation,
    e.dst_node,
    e.dst_index_id,
    f.index_id AS file_index_id,
    f.path

FROM events e

JOIN files f
    ON e.dst_node = f.node_uuid

WHERE lower(e.src_node) IN (SELECT unnest(?))
  AND TRY_CAST(e.dst_index_id AS BIGINT) != f.index_id

LIMIT 20
""", [candidates]).df()

if mismatches.empty:
    print("No destination index mismatches found.")
else:
    print(mismatches.to_string(index=False))

con.close()
