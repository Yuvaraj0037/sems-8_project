
import os
import duckdb

BASE = "/home/yuvaraj/.cache/pidsmaker/datasets/optc_201"
OUTPUT = "/mnt/d/SEM8/credential_detection_project/output"

os.makedirs(OUTPUT, exist_ok=True)
os.makedirs("/tmp/duckdb_optc", exist_ok=True)

RULE1 = f"{OUTPUT}/credential_activity_report.csv"
RULE2 = f"{OUTPUT}/credential_detection_v2.csv"
ANOMALY = f"{OUTPUT}/isolation_forest_report.csv"
GRAPH = f"{OUTPUT}/graph_correlation_report.csv"
SUBJECTS = f"{BASE}/subject_node_table/*.parquet"
REPORT = f"{OUTPUT}/integrated_investigation_report.csv"

con = duckdb.connect()

con.execute("SET memory_limit='2GB'")
con.execute("SET threads=2")
con.execute("SET temp_directory='/tmp/duckdb_optc'")
con.execute("SET preserve_insertion_order=false")

print("STARTING CORRECTED INTEGRATION")
print("=" * 60)

# Normalize paths consistently across all reports.
def path_key(column):
    return f"""
        NULLIF(
            replace(lower(trim({column})), chr(92), '/'),
            ''
        )
    """

print("1. Aggregating rule-based detection reports...")

con.execute(f"""
CREATE OR REPLACE TEMP VIEW rule1 AS
SELECT
    {path_key('process_path')} AS process_key,
    SUM(event_count) AS rule1_events,
    COUNT(*) AS rule1_report_rows,
    MAX(risk_score) AS rule1_max_score,
    STRING_AGG(DISTINCT classification, ', ') AS rule1_classification
FROM read_csv_auto('{RULE1}')
WHERE process_path IS NOT NULL
GROUP BY process_key
HAVING process_key IS NOT NULL
""")

con.execute(f"""
CREATE OR REPLACE TEMP VIEW rule2 AS
SELECT
    {path_key('process_path')} AS process_key,
    SUM(event_count) AS rule2_events,
    COUNT(*) AS rule2_report_rows,
    MAX(risk_score) AS rule2_max_score,
    STRING_AGG(DISTINCT status, ', ') AS rule2_status,
    STRING_AGG(DISTINCT reason, '; ') AS rule2_reasons
FROM read_csv_auto('{RULE2}')
WHERE process_path IS NOT NULL
GROUP BY process_key
HAVING process_key IS NOT NULL
""")

print("2. Aggregating Isolation Forest results...")

con.execute(f"""
CREATE OR REPLACE TEMP VIEW anomaly AS
SELECT
    {path_key('process_path')} AS process_key,

    COUNT(*) AS total_process_instances,

    COUNT(*) FILTER (
        WHERE status = 'ANOMALOUS'
    ) AS anomalous_process_instances,

    SUM(total_events) FILTER (
        WHERE status = 'ANOMALOUS'
    ) AS anomaly_events,

    MIN(anomaly_score) FILTER (
        WHERE status = 'ANOMALOUS'
    ) AS lowest_anomaly_score

FROM read_csv_auto('{ANOMALY}')
WHERE process_path IS NOT NULL
GROUP BY process_key
HAVING process_key IS NOT NULL
    AND process_key <> 'unknown'
""")

print("3. Resolving graph UUIDs to process paths...")

con.execute(f"""
CREATE OR REPLACE TEMP VIEW graph_evidence AS
SELECT
    {path_key('s.path')} AS process_key,
    COUNT(*) AS graph_edges,
    COUNT(DISTINCT g.target) AS connected_entities,
    STRING_AGG(DISTINCT g.operation, ', ') AS graph_operations

FROM read_csv_auto('{GRAPH}') g

INNER JOIN read_parquet('{SUBJECTS}') s
    ON g.source = s.node_uuid

WHERE s.path IS NOT NULL

GROUP BY process_key

HAVING process_key IS NOT NULL
    AND process_key <> 'unknown'
""")

print("4. Combining all evidence sources...")

con.execute("""
CREATE OR REPLACE TEMP VIEW all_processes AS

SELECT process_key FROM rule1
UNION
SELECT process_key FROM rule2
UNION
SELECT process_key FROM anomaly
UNION
SELECT process_key FROM graph_evidence
""")

query = """
SELECT
    p.process_key AS process_path,

    r1.rule1_events,
    r1.rule1_report_rows,
    r1.rule1_max_score,
    r1.rule1_classification,

    r2.rule2_events,
    r2.rule2_report_rows,
    r2.rule2_max_score,
    r2.rule2_status,
    r2.rule2_reasons,

    a.total_process_instances,
    a.anomalous_process_instances,
    a.anomaly_events,
    a.lowest_anomaly_score,

    g.graph_edges,
    g.connected_entities,
    g.graph_operations,

    (
        CASE WHEN r1.process_key IS NOT NULL THEN 1 ELSE 0 END +
        CASE WHEN r2.process_key IS NOT NULL THEN 1 ELSE 0 END +
        CASE WHEN a.process_key IS NOT NULL
                  AND a.anomalous_process_instances > 0
             THEN 1 ELSE 0 END +
        CASE WHEN g.process_key IS NOT NULL THEN 1 ELSE 0 END
    ) AS evidence_source_count,

    CONCAT_WS(', ',
        CASE WHEN r1.process_key IS NOT NULL
             THEN 'RULE_BASED_1' END,

        CASE WHEN r2.process_key IS NOT NULL
             THEN 'RULE_BASED_2' END,

        CASE WHEN a.process_key IS NOT NULL
                  AND a.anomalous_process_instances > 0
             THEN 'ISOLATION_FOREST' END,

        CASE WHEN g.process_key IS NOT NULL
             THEN 'GRAPH_CORRELATION' END
    ) AS evidence_sources,

    CASE
        WHEN (
            CASE WHEN r1.process_key IS NOT NULL THEN 1 ELSE 0 END +
            CASE WHEN r2.process_key IS NOT NULL THEN 1 ELSE 0 END +
            CASE WHEN a.process_key IS NOT NULL
                      AND a.anomalous_process_instances > 0
                 THEN 1 ELSE 0 END +
            CASE WHEN g.process_key IS NOT NULL THEN 1 ELSE 0 END
        ) >= 2
        THEN 'MULTIPLE_EVIDENCE_SOURCES'

        WHEN (
            CASE WHEN r1.process_key IS NOT NULL THEN 1 ELSE 0 END +
            CASE WHEN r2.process_key IS NOT NULL THEN 1 ELSE 0 END +
            CASE WHEN a.process_key IS NOT NULL
                      AND a.anomalous_process_instances > 0
                 THEN 1 ELSE 0 END +
            CASE WHEN g.process_key IS NOT NULL THEN 1 ELSE 0 END
        ) = 1
        THEN 'SINGLE_OR_PARTIAL_EVIDENCE'

        ELSE 'NO_MATCHED_EVIDENCE'
    END AS investigation_status

FROM all_processes p

LEFT JOIN rule1 r1 ON p.process_key = r1.process_key
LEFT JOIN rule2 r2 ON p.process_key = r2.process_key
LEFT JOIN anomaly a ON p.process_key = a.process_key
LEFT JOIN graph_evidence g ON p.process_key = g.process_key

ORDER BY evidence_source_count DESC, process_path
"""

result = con.execute(query).fetchdf()
result.to_csv(REPORT, index=False)

print("\nINTEGRATION COMPLETED")
print("=" * 60)

print("Total process paths:", len(result))

print("\nInvestigation status:")
print(result["investigation_status"].value_counts().to_string())

print("\nEvidence source coverage:")
print(result["evidence_source_count"].value_counts().sort_index().to_string())

print("\nProcesses with multiple evidence sources:")
print(
    result[result["evidence_source_count"] >= 2][
        ["process_path", "evidence_sources", "evidence_source_count"]
    ].to_string(index=False)
)

print("\nReport saved:", REPORT)

con.close()
