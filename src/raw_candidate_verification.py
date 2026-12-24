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
CREATE VIEW subjects AS
SELECT *
FROM read_parquet('{DATA}/subject_node_table/*.parquet')
""")

con.execute(f"""
CREATE VIEW files AS
SELECT *
FROM read_parquet('{DATA}/file_node_table/*.parquet')
""")

print("\nCANDIDATE PROCESS METADATA")
print("=" * 90)

metadata = con.execute("""
SELECT node_uuid, path, cmd, index_id
FROM subjects
WHERE lower(node_uuid) IN (
    SELECT unnest(?)
)
""", [candidates]).df()

print(metadata.to_string(index=False))

print("\nRAW CREDENTIAL-RELATED EVENTS")
print("=" * 90)

for candidate in candidates:

    print(f"\nPROCESS UUID: {candidate}")

    result = con.execute("""
    SELECT
        e.event_uuid,
        e.timestamp_rec,
        e.operation,
        e.src_node,
        e.src_index_id,
        e.dst_node,
        e.dst_index_id,
        f.path AS destination_path

    FROM events e

    LEFT JOIN files f
        ON e.dst_node = f.node_uuid

    WHERE lower(e.src_node) = lower(?)

      AND (
          lower(f.path) LIKE '%/credentials/%'
          OR lower(f.path) LIKE '%/config/system'
          OR lower(f.path) LIKE '%/config/security'
          OR lower(f.path) LIKE '%/config/sam'
          OR lower(f.path) LIKE '%/security.log%'
      )

    ORDER BY e.timestamp_rec

    LIMIT 40
    """, [candidate]).df()

    if result.empty:
        print("No matching raw events found.")
    else:
        print(result.to_string(index=False))

print("\nRAW EVENT VERIFICATION COMPLETED")

con.close()
