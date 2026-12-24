
import duckdb
from pathlib import Path

# ============================================================
# CONFIGURATION
# ============================================================

DATASET = Path.home() / ".cache/pidsmaker/datasets/optc_201"

EVENT_DIR = DATASET / "event_table"
SUBJECT_FILE = DATASET / "subject_node_table/part-00000.parquet"
FILE_FILE = DATASET / "file_node_table/part-00000.parquet"
NETWORK_FILE = DATASET / "netflow_node_table/part-00000.parquet"

OUTPUT_DIR = Path("output")
OUTPUT_DIR.mkdir(exist_ok=True)

EVENT_OUTPUT = OUTPUT_DIR / "browser_registry_events.csv"
SUMMARY_OUTPUT = OUTPUT_DIR / "browser_registry_summary.csv"
PROCESS_OUTPUT = OUTPUT_DIR / "browser_registry_processes.csv"

# ============================================================
# DUCKDB CONFIGURATION
# ============================================================

con = duckdb.connect()

con.execute("SET memory_limit='700MB'")
con.execute("SET threads=1")
con.execute("SET preserve_insertion_order=false")
con.execute("SET temp_directory='/tmp/duckdb_optc'")

print("\nBROWSER AND REGISTRY CORRELATION")
print("=" * 75)

# ============================================================
# STEP 1: VALIDATE INPUT FILES
# ============================================================

required_files = [
    SUBJECT_FILE,
    FILE_FILE,
    NETWORK_FILE
]

for file in required_files:
    if not file.exists():
        raise FileNotFoundError(f"Missing dataset file: {file}")

if not list(EVENT_DIR.glob("*.parquet")):
    raise FileNotFoundError("Event parquet files not found")

print("Dataset files validated.")

# ============================================================
# STEP 2: IDENTIFY TARGET PROCESS RECORDS
# ============================================================

con.execute(f"""
CREATE OR REPLACE TEMP VIEW subjects AS
SELECT
    node_uuid,
    path,
    cmd
FROM read_parquet('{SUBJECT_FILE}')
""")

con.execute("""
CREATE OR REPLACE TEMP TABLE selected_processes AS
SELECT
    node_uuid AS process_uuid,
    path AS process_path,
    cmd AS command_line,

    CASE
        WHEN lower(coalesce(path, '')) LIKE '%geckodriver%'
            THEN 'GECKODRIVER'

        WHEN lower(coalesce(path, '')) LIKE '%firefox.exe%'
            THEN 'FIREFOX'

        WHEN lower(coalesce(path, '')) LIKE '%reg.exe%'
             AND lower(coalesce(cmd, '')) LIKE '%outlook%'
            THEN 'OUTLOOK_REGISTRY'

        ELSE 'OTHER'
    END AS process_category

FROM subjects

WHERE
    lower(coalesce(path, '')) LIKE '%geckodriver%'
    OR lower(coalesce(path, '')) LIKE '%firefox.exe%'
    OR (
        lower(coalesce(path, '')) LIKE '%reg.exe%'
        AND lower(coalesce(cmd, '')) LIKE '%outlook%'
    )
""")

process_count = con.execute("""
SELECT COUNT(*) FROM selected_processes
""").fetchone()[0]

print(f"Selected process records: {process_count}")

# Export process inventory
con.execute(f"""
COPY (
    SELECT *
    FROM selected_processes
    ORDER BY process_category, process_uuid
)
TO '{PROCESS_OUTPUT.as_posix()}'
(HEADER, DELIMITER ',')
""")

# ============================================================
# STEP 3: CORRELATE EVENT RECORDS
# ============================================================

con.execute(f"""
CREATE OR REPLACE TEMP VIEW correlated_events AS

SELECT
    s.process_uuid,
    s.process_path,
    s.command_line,
    s.process_category,

    e.event_uuid,
    e.operation,
    e.timestamp_rec,

    e.src_node,
    e.dst_node,

    f.path AS destination_file,

    n.src_addr AS network_source_ip,
    n.src_port AS network_source_port,
    n.dst_addr AS network_destination_ip,
    n.dst_port AS network_destination_port,

    CASE
        WHEN f.node_uuid IS NOT NULL THEN 'FILE'
        WHEN n.node_uuid IS NOT NULL THEN 'NETWORK'
        ELSE 'UNRESOLVED'
    END AS destination_type

FROM read_parquet('{(EVENT_DIR / "*.parquet").as_posix()}') e

INNER JOIN selected_processes s
    ON e.src_node = s.process_uuid

LEFT JOIN read_parquet('{FILE_FILE.as_posix()}') f
    ON e.dst_node = f.node_uuid

LEFT JOIN read_parquet('{NETWORK_FILE.as_posix()}') n
    ON e.dst_node = n.node_uuid
""")

# ============================================================
# STEP 4: EXPORT DETAILED EVENT EVIDENCE
# ============================================================

print("Exporting correlated event records...")

con.execute(f"""
COPY (
    SELECT *
    FROM correlated_events
    ORDER BY timestamp_rec
)
TO '{EVENT_OUTPUT.as_posix()}'
(HEADER, DELIMITER ',')
""")

# ============================================================
# STEP 5: PROCESS-LEVEL EVENT SUMMARY
# ============================================================

print("Generating process summary...")

con.execute(f"""
COPY (
    SELECT
        process_uuid,
        process_path,
        command_line,
        process_category,

        operation,
        destination_type,
        destination_file,

        network_source_ip,
        network_source_port,
        network_destination_ip,
        network_destination_port,

        COUNT(*) AS event_count,

        MIN(timestamp_rec) AS first_timestamp,
        MAX(timestamp_rec) AS last_timestamp

    FROM correlated_events

    GROUP BY
        process_uuid,
        process_path,
        command_line,
        process_category,
        operation,
        destination_type,
        destination_file,
        network_source_ip,
        network_source_port,
        network_destination_ip,
        network_destination_port

    ORDER BY event_count DESC
)
TO '{SUMMARY_OUTPUT.as_posix()}'
(HEADER, DELIMITER ',')
""")

# ============================================================
# STEP 6: DISPLAY RESULTS
# ============================================================

print("\nCORRELATION COMPLETED")
print("=" * 75)

print("\nPROCESS CATEGORY DISTRIBUTION")

categories = con.execute("""
SELECT
    process_category,
    COUNT(*) AS process_count
FROM selected_processes
GROUP BY process_category
ORDER BY process_count DESC
""").fetchdf()

print(categories.to_string(index=False))

print("\nEVENT OPERATION DISTRIBUTION")

operations = con.execute("""
SELECT
    process_category,
    operation,
    COUNT(*) AS event_count
FROM correlated_events
GROUP BY process_category, operation
ORDER BY process_category, event_count DESC
""").fetchdf()

print(operations.to_string(index=False))

print("\nDESTINATION TYPE DISTRIBUTION")

destinations = con.execute("""
SELECT
    process_category,
    destination_type,
    COUNT(*) AS event_count
FROM correlated_events
GROUP BY process_category, destination_type
ORDER BY process_category, event_count DESC
""").fetchdf()

print(destinations.to_string(index=False))

print("\nOUTPUT FILES")
print("=" * 75)
print(PROCESS_OUTPUT)
print(EVENT_OUTPUT)
print(SUMMARY_OUTPUT)

con.close()

print("\nINVESTIGATION FINISHED")
