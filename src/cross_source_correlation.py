
import duckdb
from pathlib import Path

# ============================================================
# CONFIGURATION
# ============================================================

OUTPUT = Path("output")
OUTPUT.mkdir(exist_ok=True)

FILES = {
    "credential": OUTPUT / "credential_activity_summary.csv",
    "browser": OUTPUT / "browser_registry_summary.csv",
    "integrated": OUTPUT / "integrated_investigation_report.csv",
    "graph": OUTPUT / "graph_correlation_report.csv",
    "anomaly": OUTPUT / "isolation_forest_report.csv",
    "network": OUTPUT / "network_process_attribution.csv",
}

CORRELATION_OUTPUT = OUTPUT / "cross_source_correlation.csv"
EVIDENCE_OUTPUT = OUTPUT / "cross_source_evidence_summary.csv"
TIMELINE_OUTPUT = OUTPUT / "cross_source_timeline.csv"

# ============================================================
# VALIDATION
# ============================================================

print("\nMULTI-SOURCE EVENT CORRELATION")
print("=" * 75)

for name, path in FILES.items():
    if not path.exists():
        raise FileNotFoundError(
            f"Missing {name} report: {path}"
        )

print("All input reports validated.")

# ============================================================
# DUCKDB CONFIGURATION
# ============================================================

con = duckdb.connect()

con.execute("SET memory_limit='700MB'")
con.execute("SET threads=1")
con.execute("SET preserve_insertion_order=false")
con.execute("SET temp_directory='/tmp/duckdb_optc'")

# ============================================================
# STEP 1: LOAD REPORTS
# ============================================================

print("\nLoading investigation reports...")

for name, path in FILES.items():

    con.execute(f"""
        CREATE OR REPLACE VIEW {name}_report AS

        SELECT *
        FROM read_csv_auto(
            '{path.as_posix()}',
            header=true,
            sample_size=10000,
            ignore_errors=true
        )
    """)

# ============================================================
# STEP 2: BUILD UNIQUE PROCESS INVENTORY
# ============================================================

print("Building unique process inventory...")

con.execute("""
CREATE OR REPLACE TEMP TABLE process_inventory AS

WITH all_processes AS (

    SELECT
        LOWER(TRIM(CAST(process_uuid AS VARCHAR)))
            AS process_uuid,

        NULLIF(TRIM(CAST(process_path AS VARCHAR)), '')
            AS process_path

    FROM credential_report

    WHERE process_uuid IS NOT NULL

    UNION ALL

    SELECT
        LOWER(TRIM(CAST(process_uuid AS VARCHAR)))
            AS process_uuid,

        NULLIF(TRIM(CAST(process_path AS VARCHAR)), '')
            AS process_path

    FROM browser_report

    WHERE process_uuid IS NOT NULL
)

SELECT
    process_uuid,

    MIN(process_path) AS process_path,

    LOWER(TRIM(MIN(process_path)))
        AS normalized_path

FROM all_processes

WHERE process_uuid IS NOT NULL
  AND process_uuid <> ''

GROUP BY process_uuid
""")

process_count = con.execute("""
SELECT COUNT(*)
FROM process_inventory
""").fetchone()[0]

print("Unique process UUIDs:", process_count)

# ============================================================
# STEP 3: CREDENTIAL EVIDENCE
# ============================================================

print("Preparing credential evidence...")

con.execute("""
CREATE OR REPLACE TEMP VIEW credential_evidence AS

SELECT

    LOWER(TRIM(CAST(process_uuid AS VARCHAR)))
        AS process_uuid,

    SUM(
        COALESCE(TRY_CAST(event_count AS BIGINT), 0)
    ) AS credential_events,

    COUNT(*) AS credential_report_rows,

    MIN(TRY_CAST(first_timestamp AS BIGINT))
        AS credential_first_timestamp,

    MAX(TRY_CAST(last_timestamp AS BIGINT))
        AS credential_last_timestamp,

    STRING_AGG(
        DISTINCT CAST(sensitive_category AS VARCHAR),
        ', '
    ) AS sensitive_categories

FROM credential_report

WHERE process_uuid IS NOT NULL

GROUP BY 1
""")

# ============================================================
# STEP 4: BROWSER AND REGISTRY EVIDENCE
# ============================================================

print("Preparing browser and registry evidence...")

con.execute("""
CREATE OR REPLACE TEMP VIEW browser_evidence AS

SELECT

    LOWER(TRIM(CAST(process_uuid AS VARCHAR)))
        AS process_uuid,

    SUM(
        COALESCE(TRY_CAST(event_count AS BIGINT), 0)
    ) AS browser_events,

    COUNT(*) AS browser_report_rows,

    MIN(TRY_CAST(first_timestamp AS BIGINT))
        AS browser_first_timestamp,

    MAX(TRY_CAST(last_timestamp AS BIGINT))
        AS browser_last_timestamp,

    STRING_AGG(
        DISTINCT CAST(process_category AS VARCHAR),
        ', '
    ) AS browser_categories,

    SUM(
        CASE
            WHEN UPPER(CAST(destination_type AS VARCHAR)) = 'NETWORK'
            THEN COALESCE(TRY_CAST(event_count AS BIGINT), 0)
            ELSE 0
        END
    ) AS browser_network_events,

    SUM(
        CASE
            WHEN UPPER(CAST(destination_type AS VARCHAR)) = 'FILE'
            THEN COALESCE(TRY_CAST(event_count AS BIGINT), 0)
            ELSE 0
        END
    ) AS browser_file_events

FROM browser_report

WHERE process_uuid IS NOT NULL

GROUP BY 1
""")

# ============================================================
# STEP 5: ISOLATION FOREST EVIDENCE
# ============================================================

print("Preparing anomaly evidence...")

con.execute("""
CREATE OR REPLACE TEMP VIEW anomaly_evidence AS

SELECT

    LOWER(TRIM(CAST(process_id AS VARCHAR)))
        AS process_uuid,

    COUNT(*) AS anomaly_report_rows,

    SUM(
        CASE
            WHEN UPPER(TRIM(CAST(status AS VARCHAR))) = 'ANOMALOUS'
            THEN 1
            ELSE 0
        END
    ) AS anomalous_records,

    SUM(
        CASE
            WHEN UPPER(TRIM(CAST(status AS VARCHAR))) = 'NORMAL'
            THEN 1
            ELSE 0
        END
    ) AS normal_records,

    SUM(
        COALESCE(TRY_CAST(total_events AS BIGINT), 0)
    ) AS anomaly_source_events,

    MIN(TRY_CAST(anomaly_score AS DOUBLE))
        AS lowest_anomaly_score

FROM anomaly_report

WHERE process_id IS NOT NULL

GROUP BY 1
""")

# ============================================================
# STEP 6: GRAPH EVIDENCE
# ============================================================

print("Preparing graph evidence...")

con.execute("""
CREATE OR REPLACE TEMP VIEW graph_evidence AS

SELECT

    LOWER(TRIM(CAST(source AS VARCHAR)))
        AS process_uuid,

    COUNT(*) AS graph_edges,

    COUNT(DISTINCT target) AS graph_targets,

    STRING_AGG(
        DISTINCT CAST(operation AS VARCHAR),
        ', '
    ) AS graph_operations,

    MIN(TRY_CAST(timestamp AS BIGINT))
        AS graph_first_timestamp,

    MAX(TRY_CAST(timestamp AS BIGINT))
        AS graph_last_timestamp

FROM graph_report

WHERE UPPER(TRIM(CAST(source_type AS VARCHAR))) = 'PROCESS'
  AND source IS NOT NULL

GROUP BY 1
""")

# ============================================================
# STEP 7: INTEGRATED DETECTION CONTEXT
# ============================================================

print("Preparing integrated investigation context...")

con.execute("""
CREATE OR REPLACE TEMP VIEW integrated_evidence AS

SELECT

    LOWER(TRIM(CAST(process_path AS VARCHAR)))
        AS normalized_path,

    SUM(
        COALESCE(TRY_CAST(rule1_events AS BIGINT), 0)
    ) AS rule1_events,

    SUM(
        COALESCE(TRY_CAST(rule2_events AS BIGINT), 0)
    ) AS rule2_events,

    SUM(
        COALESCE(
            TRY_CAST(anomalous_process_instances AS BIGINT),
            0
        )
    ) AS integrated_anomalous_instances,

    SUM(
        COALESCE(TRY_CAST(anomaly_events AS BIGINT), 0)
    ) AS integrated_anomaly_events,

    SUM(
        COALESCE(TRY_CAST(graph_edges AS BIGINT), 0)
    ) AS integrated_graph_edges,

    STRING_AGG(
        DISTINCT CAST(investigation_status AS VARCHAR),
        ', '
    ) AS investigation_status

FROM integrated_report

WHERE process_path IS NOT NULL

GROUP BY 1
""")

# ============================================================
# STEP 8: NETWORK CONTEXT
# ============================================================

print("Preparing network attribution context...")

con.execute("""
CREATE OR REPLACE TEMP VIEW network_evidence AS

SELECT

    LOWER(TRIM(CAST(process_path AS VARCHAR)))
        AS normalized_path,

    SUM(
        COALESCE(TRY_CAST(event_count AS BIGINT), 0)
    ) AS attributed_network_events,

    COUNT(*) AS network_report_rows

FROM network_report

WHERE process_path IS NOT NULL

GROUP BY 1
""")

# ============================================================
# STEP 9: COMBINE ALL EVIDENCE
# ============================================================

print("Combining evidence sources...")

con.execute("""
CREATE OR REPLACE TEMP TABLE combined_evidence AS

SELECT

    p.process_uuid,
    p.process_path,
    p.normalized_path,

    -- Credential evidence

    COALESCE(c.credential_events, 0)
        AS credential_events,

    COALESCE(c.credential_report_rows, 0)
        AS credential_report_rows,

    c.credential_first_timestamp,
    c.credential_last_timestamp,

    c.sensitive_categories,

    -- Browser evidence

    COALESCE(b.browser_events, 0)
        AS browser_events,

    COALESCE(b.browser_report_rows, 0)
        AS browser_report_rows,

    b.browser_first_timestamp,
    b.browser_last_timestamp,

    COALESCE(b.browser_network_events, 0)
        AS browser_network_events,

    COALESCE(b.browser_file_events, 0)
        AS browser_file_events,

    b.browser_categories,

    -- Anomaly evidence

    COALESCE(a.anomaly_report_rows, 0)
        AS anomaly_report_rows,

    COALESCE(a.anomalous_records, 0)
        AS anomalous_records,

    COALESCE(a.normal_records, 0)
        AS normal_records,

    COALESCE(a.anomaly_source_events, 0)
        AS anomaly_source_events,

    a.lowest_anomaly_score,

    -- Graph evidence

    COALESCE(g.graph_edges, 0)
        AS graph_edges,

    COALESCE(g.graph_targets, 0)
        AS graph_targets,

    g.graph_operations,
    g.graph_first_timestamp,
    g.graph_last_timestamp,

    -- Integrated investigation context

    COALESCE(i.rule1_events, 0)
        AS rule1_events,

    COALESCE(i.rule2_events, 0)
        AS rule2_events,

    COALESCE(i.integrated_anomalous_instances, 0)
        AS integrated_anomalous_instances,

    COALESCE(i.integrated_anomaly_events, 0)
        AS integrated_anomaly_events,

    COALESCE(i.integrated_graph_edges, 0)
        AS integrated_graph_edges,

    i.investigation_status,

    -- Network context

    COALESCE(n.attributed_network_events, 0)
        AS attributed_network_events,

    COALESCE(n.network_report_rows, 0)
        AS network_report_rows,

    -- Evidence flags

    CASE
        WHEN c.process_uuid IS NOT NULL
         AND c.credential_report_rows > 0
        THEN 1 ELSE 0
    END AS has_credential_evidence,

    CASE
        WHEN b.process_uuid IS NOT NULL
         AND b.browser_report_rows > 0
        THEN 1 ELSE 0
    END AS has_browser_evidence,

    CASE
        WHEN COALESCE(a.anomalous_records, 0) > 0
        THEN 1 ELSE 0
    END AS has_anomaly_record,

    CASE
        WHEN COALESCE(g.graph_edges, 0) > 0
        THEN 1 ELSE 0
    END AS has_graph_evidence,

    CASE
        WHEN i.normalized_path IS NOT NULL
        THEN 1 ELSE 0
    END AS has_integrated_context,

    CASE
        WHEN n.normalized_path IS NOT NULL
        THEN 1 ELSE 0
    END AS has_network_context

FROM process_inventory p

LEFT JOIN credential_evidence c
    ON p.process_uuid = c.process_uuid

LEFT JOIN browser_evidence b
    ON p.process_uuid = b.process_uuid

LEFT JOIN anomaly_evidence a
    ON p.process_uuid = a.process_uuid

LEFT JOIN graph_evidence g
    ON p.process_uuid = g.process_uuid

LEFT JOIN integrated_evidence i
    ON p.normalized_path = i.normalized_path

LEFT JOIN network_evidence n
    ON p.normalized_path = n.normalized_path
""")

# ============================================================
# STEP 10: FINAL EVIDENCE COUNT
# ============================================================

print("Calculating evidence counts...")

con.execute("""
CREATE OR REPLACE TEMP VIEW final_evidence AS

SELECT

    *,

    (
        has_credential_evidence
        + has_browser_evidence
        + has_anomaly_record
        + has_graph_evidence
    ) AS evidence_source_count,

    CASE

        WHEN has_credential_evidence = 1
         AND has_browser_evidence = 1
        THEN 'CREDENTIAL_AND_BROWSER_ACTIVITY'

        WHEN has_credential_evidence = 1
        THEN 'CREDENTIAL_ACTIVITY'

        WHEN has_browser_evidence = 1
        THEN 'BROWSER_OR_REGISTRY_ACTIVITY'

        ELSE 'OTHER_CORRELATED_ACTIVITY'

    END AS investigation_category

FROM combined_evidence
""")

# ============================================================
# STEP 11: EVIDENCE FLAG VALIDATION
# ============================================================

print("\nEVIDENCE FLAG VALIDATION")

print(con.execute("""
SELECT

    COUNT(*) AS total_processes,

    SUM(has_credential_evidence)
        AS credential_matches,

    SUM(has_browser_evidence)
        AS browser_matches,

    SUM(has_anomaly_record)
        AS anomaly_matches,

    SUM(has_graph_evidence)
        AS graph_matches,

    SUM(has_integrated_context)
        AS integrated_context_matches,

    SUM(has_network_context)
        AS network_context_matches

FROM combined_evidence
""").fetchdf().to_string(index=False))

# ============================================================
# STEP 12: EXPORT PROCESS-LEVEL REPORT
# ============================================================

print("\nExporting process-level correlation...")

con.execute(f"""
COPY (

    SELECT *

    FROM final_evidence

    ORDER BY
        evidence_source_count DESC,
        credential_events DESC,
        browser_events DESC,
        anomalous_records DESC

)

TO '{CORRELATION_OUTPUT.as_posix()}'

(HEADER, DELIMITER ',')
""")

# ============================================================
# STEP 13: EXPORT EVIDENCE SUMMARY
# ============================================================

print("Exporting evidence summary...")

con.execute(f"""
COPY (

    SELECT

        investigation_category,

        COUNT(*) AS process_count,

        SUM(credential_events)
            AS credential_events,

        SUM(browser_events)
            AS browser_events,

        SUM(anomalous_records)
            AS anomalous_records,

        SUM(graph_edges)
            AS graph_edges,

        COUNT(DISTINCT
            CASE
                WHEN has_network_context = 1
                THEN normalized_path
            END
        ) AS network_context_paths,

        AVG(evidence_source_count)
            AS average_evidence_sources

    FROM final_evidence

    GROUP BY investigation_category

    ORDER BY process_count DESC

)

TO '{EVIDENCE_OUTPUT.as_posix()}'

(HEADER, DELIMITER ',')
""")

# ============================================================
# STEP 14: EXPORT EVENT TIMELINE
# ============================================================

print("Exporting event timeline...")

con.execute(f"""
COPY (

    SELECT
        process_uuid,
        process_path,
        evidence_source,
        first_timestamp,
        last_timestamp,
        event_count

    FROM (

        SELECT

            p.process_uuid,
            p.process_path,

            'CREDENTIAL_ACTIVITY' AS evidence_source,

            c.credential_first_timestamp AS first_timestamp,
            c.credential_last_timestamp AS last_timestamp,

            c.credential_events AS event_count

        FROM process_inventory p

        JOIN credential_evidence c
            USING (process_uuid)

        UNION ALL

        SELECT

            p.process_uuid,
            p.process_path,

            'BROWSER_ACTIVITY',

            b.browser_first_timestamp,
            b.browser_last_timestamp,

            b.browser_events

        FROM process_inventory p

        JOIN browser_evidence b
            USING (process_uuid)

        UNION ALL

        SELECT

            p.process_uuid,
            p.process_path,

            'GRAPH_ACTIVITY',

            g.graph_first_timestamp,
            g.graph_last_timestamp,

            g.graph_edges

        FROM process_inventory p

        JOIN graph_evidence g
            USING (process_uuid)

    ) AS timeline

    ORDER BY first_timestamp

)

TO '{TIMELINE_OUTPUT.as_posix()}'

(HEADER, DELIMITER ',')
""")

# ============================================================
# STEP 15: DISPLAY RESULTS
# ============================================================

print("\nCORRELATION COMPLETED")
print("=" * 75)

print("\nEVIDENCE SOURCE DISTRIBUTION")

print(con.execute("""
SELECT

    evidence_source_count,

    COUNT(*) AS process_count

FROM final_evidence

GROUP BY evidence_source_count

ORDER BY evidence_source_count DESC
""").fetchdf().to_string(index=False))

print("\nINVESTIGATION CATEGORY DISTRIBUTION")

print(con.execute("""
SELECT *

FROM read_csv_auto(
    'output/cross_source_evidence_summary.csv'
)

""").fetchdf().to_string(index=False))

print("\nTOP CORRELATED PROCESS RECORDS")

print(con.execute("""
SELECT

    process_uuid,
    process_path,

    credential_events,
    browser_events,

    anomalous_records,
    graph_edges,

    attributed_network_events,

    evidence_source_count,
    investigation_category

FROM final_evidence

ORDER BY

    evidence_source_count DESC,
    credential_events DESC,
    anomalous_records DESC

LIMIT 20

""").fetchdf().to_string(index=False))

# ============================================================
# STEP 16: OUTPUT FILES
# ============================================================

print("\nOUTPUT FILES")

print(CORRELATION_OUTPUT)
print(EVIDENCE_OUTPUT)
print(TIMELINE_OUTPUT)

con.close()

print("\nMULTI-SOURCE INVESTIGATION FINISHED")
