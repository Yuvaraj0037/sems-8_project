
import duckdb
from pathlib import Path

# =====================================================
# CONFIGURATION
# =====================================================

DATASET = Path.home() / ".cache/pidsmaker/datasets/optc_201"

EVENT_DIR = DATASET / "event_table"
SUBJECT_FILE = DATASET / "subject_node_table/part-00000.parquet"
FILE_FILE = DATASET / "file_node_table/part-00000.parquet"

OUTPUT_DIR = Path("output")
OUTPUT_DIR.mkdir(exist_ok=True)

DETAIL_OUTPUT = OUTPUT_DIR / "credential_activity_detail.csv"
SUMMARY_OUTPUT = OUTPUT_DIR / "credential_activity_summary.csv"

con = duckdb.connect()

con.execute("SET memory_limit='700MB'")
con.execute("SET threads=1")
con.execute("SET preserve_insertion_order=false")
con.execute("SET temp_directory='/tmp/duckdb_optc'")

print("\nCREDENTIAL ACTIVITY INVESTIGATION")
print("=" * 75)

# =====================================================
# STEP 1: LOAD SUBJECT AND FILE METADATA
# =====================================================

con.execute(f"""
CREATE OR REPLACE TEMP VIEW subjects AS
SELECT
    node_uuid,
    path,
    cmd
FROM read_parquet('{SUBJECT_FILE}')
""")

con.execute(f"""
CREATE OR REPLACE TEMP VIEW files AS
SELECT
    node_uuid,
    path
FROM read_parquet('{FILE_FILE}')
""")

# =====================================================

# STEP 2: IDENTIFY CREDENTIAL-RELATED FILES
# =====================================================

con.execute("""
CREATE OR REPLACE TEMP TABLE sensitive_files AS
SELECT
    node_uuid,
    path,

    CASE
        WHEN regexp_matches(
            lower(path),
            '(^|/)config/sam(\\.[^/]*)?$'
        )
        THEN 'SAM_HIVE'

        WHEN regexp_matches(
            lower(path),
            '(^|/)config/security(\\.[^/]*)?$'
        )
        THEN 'SECURITY_HIVE'

        WHEN regexp_matches(
            lower(path),
            '(^|/)config/system(\\.[^/]*)?$'
        )
        THEN 'SYSTEM_HIVE'

        WHEN regexp_matches(
            lower(path),
            '(^|/)credentials(/|$)'
        )
        THEN 'CREDENTIAL_DIRECTORY'

        WHEN lower(path) LIKE '%/ntds.dit'
        THEN 'NTDS_DATABASE'

        ELSE 'OTHER'
    END AS sensitive_category

FROM files

WHERE
    regexp_matches(
        lower(path),
        '(^|/)config/(sam|security|system)(\\.[^/]*)?$'
    )
    OR regexp_matches(
        lower(path),
        '(^|/)credentials(/|$)'
    )
    OR lower(path) LIKE '%/ntds.dit'
""")

sensitive_count = con.execute("""
    SELECT COUNT(*) FROM sensitive_files
""").fetchone()[0]

print("Sensitive file records:", sensitive_count)

print("\\nSENSITIVE FILE CATEGORY DISTRIBUTION")

category_distribution = con.execute("""
    SELECT
        sensitive_category,
        COUNT(*) AS file_records
    FROM sensitive_files
    GROUP BY sensitive_category
    ORDER BY file_records DESC
""").df()

print(category_distribution)


# =====================================================
# STEP 3: CORRELATE EVENT RECORDS
# =====================================================

con.execute(f"""
CREATE OR REPLACE TEMP VIEW credential_events AS

SELECT
    e.event_uuid,
    e.timestamp_rec,
    e.operation,

    e.src_node AS process_uuid,
    s.path AS process_path,
    s.cmd AS command_line,

    e.dst_node AS destination_node,
    f.path AS destination_path,
    f.sensitive_category,

    CASE
        WHEN f.node_uuid IS NOT NULL THEN 'MATCHED_SENSITIVE_FILE'
        WHEN e.dst_node = e.src_node THEN 'SELF_REFERENCE'
        ELSE 'UNRESOLVED_DESTINATION'
    END AS evidence_type

FROM read_parquet('{(EVENT_DIR / "*.parquet").as_posix()}') e

INNER JOIN sensitive_files f
    ON e.dst_node = f.node_uuid

LEFT JOIN subjects s
    ON e.src_node = s.node_uuid
""")

# =====================================================
# STEP 4: EXPORT DETAILED EVIDENCE
# =====================================================

print("Exporting credential-related events...")

con.execute(f"""
COPY (
    SELECT *
    FROM credential_events
    ORDER BY timestamp_rec
)
TO '{DETAIL_OUTPUT.as_posix()}'
(HEADER, DELIMITER ',')
""")

# =====================================================
# STEP 5: PROCESS-LEVEL SUMMARY
# =====================================================

con.execute(f"""
COPY (
    SELECT
        process_uuid,
        process_path,
        command_line,

        sensitive_category,
        destination_path,
        operation,

        COUNT(*) AS event_count,

        MIN(timestamp_rec) AS first_timestamp,
        MAX(timestamp_rec) AS last_timestamp

    FROM credential_events

    GROUP BY
        process_uuid,
        process_path,
        command_line,
        sensitive_category,
        destination_path,
        operation

    ORDER BY event_count DESC
)
TO '{SUMMARY_OUTPUT.as_posix()}'
(HEADER, DELIMITER ',')
""")

# =====================================================
# STEP 6: DISPLAY RESULTS
# =====================================================

print("\nSENSITIVE FILE CATEGORY DISTRIBUTION")

print(con.execute("""
SELECT
    sensitive_category,
    COUNT(*) AS event_count
FROM credential_events
GROUP BY sensitive_category
ORDER BY event_count DESC
""").fetchdf().to_string(index=False))

print("\nPROCESS DISTRIBUTION")

print(con.execute("""
SELECT
    process_path,
    sensitive_category,
    operation,
    COUNT(*) AS event_count
FROM credential_events
GROUP BY process_path, sensitive_category, operation
ORDER BY event_count DESC
LIMIT 30
""").fetchdf().to_string(index=False))

print("\nEVIDENCE TYPE DISTRIBUTION")

print(con.execute("""
SELECT
    evidence_type,
    COUNT(*) AS event_count
FROM credential_events
GROUP BY evidence_type
""").fetchdf().to_string(index=False))

print("\nOUTPUT FILES")
print(DETAIL_OUTPUT)
print(SUMMARY_OUTPUT)

con.close()

print("\nCREDENTIAL INVESTIGATION COMPLETED")
