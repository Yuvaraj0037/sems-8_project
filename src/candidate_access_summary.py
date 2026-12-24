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

result = con.execute("""
SELECT
    e.src_node AS process_uuid,
    s.process_name,
    CASE
        WHEN lower(f.path) LIKE '%/credentials/%'
            THEN 'CREDENTIAL_DIRECTORY'
        WHEN regexp_matches(
            lower(f.path),
            '(^|/)config/(sam|security|system)(\\.[^/]*)?$'
        )
            THEN 'SENSITIVE_REGISTRY_HIVE'
        WHEN lower(f.path) LIKE '%/security.log%'
            THEN 'SECURITY_HIVE_LOG'
        ELSE 'OTHER'
    END AS target_category,
    e.operation,
    COUNT(*) AS event_count,
    MIN(e.timestamp_rec) AS first_timestamp,
    MAX(e.timestamp_rec) AS last_timestamp

FROM events e

JOIN files f
    ON e.dst_node = f.node_uuid
   AND TRY_CAST(e.dst_index_id AS BIGINT) = f.index_id

JOIN (
    SELECT
        node_uuid,
        path AS process_name
    FROM read_parquet('""" + DATA + """/subject_node_table/*.parquet')
) s
    ON e.src_node = s.node_uuid
   AND TRY_CAST(e.src_index_id AS BIGINT) = (
       SELECT index_id
       FROM read_parquet('""" + DATA + """/subject_node_table/*.parquet')
       WHERE node_uuid = e.src_node
       LIMIT 1
   )

WHERE lower(e.src_node) IN (SELECT unnest(?))
  AND (
      lower(f.path) LIKE '%/credentials/%'
      OR regexp_matches(
          lower(f.path),
          '(^|/)config/(sam|security|system)(\\.[^/]*)?$'
      )
      OR lower(f.path) LIKE '%/security.log%'
  )

GROUP BY ALL
ORDER BY process_name, target_category, event_count DESC
""", [candidates]).df()

print("\nCANDIDATE ACCESS SUMMARY")
print("=" * 100)
print(result.to_string(index=False))

con.close()
