import duckdb
import pandas as pd

DATA = "/home/yuvaraj/.cache/pidsmaker/datasets/optc_201"
CANDIDATE = "6f38b861-90c4-4994-b88a-f185815f6656"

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

con.execute(f"""
CREATE VIEW network AS
SELECT *
FROM read_parquet('{DATA}/netflow_node_table/*.parquet')
""")

query = """
WITH activity AS (

    SELECT
        CAST(e.timestamp_rec / 600000000000 AS BIGINT) AS time_bucket,
        'CREDENTIAL_FILE_ACTIVITY' AS activity_type,
        e.operation,
        f.path AS target,
        NULL AS destination_ip,
        NULL AS destination_port

    FROM events e

    JOIN files f
      ON e.dst_node = f.node_uuid
     AND TRY_CAST(e.dst_index_id AS BIGINT) = f.index_id

    WHERE lower(e.src_node) = lower(?)
      AND (
          lower(f.path) LIKE '%/credentials/%'
          OR regexp_matches(
              lower(f.path),
              '(^|/)config/(sam|security|system)(\\.[^/]*)?$'
          )
          OR lower(f.path) LIKE '%/security.log%'
      )

    UNION ALL

    SELECT
        CAST(e.timestamp_rec / 600000000000 AS BIGINT) AS time_bucket,
        'SMB_NETWORK_ACTIVITY' AS activity_type,
        e.operation,
        NULL AS target,
        n.dst_addr AS destination_ip,
        CAST(n.dst_port AS VARCHAR) AS destination_port

    FROM events e

    JOIN network n
      ON e.dst_node = n.node_uuid
     AND TRY_CAST(e.dst_index_id AS BIGINT) = n.index_id

    WHERE lower(e.src_node) = lower(?)
      AND CAST(n.dst_port AS VARCHAR) = '445'
)

SELECT
    time_bucket,
    activity_type,
    operation,
    COUNT(*) AS event_count,
    COUNT(DISTINCT target) AS distinct_file_targets,
    COUNT(DISTINCT destination_ip) AS distinct_network_targets,
    STRING_AGG(DISTINCT destination_ip, ', ') AS destination_ips

FROM activity

GROUP BY time_bucket, activity_type, operation
ORDER BY time_bucket, activity_type, operation
"""

result = con.execute(query, [CANDIDATE, CANDIDATE]).df()

if result.empty:
    print("No matching activity found.")
else:
    result["window_start_utc"] = pd.to_datetime(
        result["time_bucket"] * 600,
        unit="s",
        utc=True
    )

    result = result[
        [
            "window_start_utc",
            "activity_type",
            "operation",
            "event_count",
            "distinct_file_targets",
            "distinct_network_targets",
            "destination_ips"
        ]
    ]

    print("\nSYSTEM PROCESS TEN-MINUTE ACTIVITY TIMELINE")
    print("=" * 110)
    print(result.to_string(index=False))

    result.to_csv(
        "output/system_timeline_correlation.csv",
        index=False
    )

    print("\nReport saved: output/system_timeline_correlation.csv")

con.close()
