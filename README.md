# SEM 8 – Credential Activity Detection Project

## 1. Project Overview

This project uses the DARPA OpTC dataset to analyze credential-related activity, correlate system logs, and generate investigation reports.

## 2. Project Objectives

- Analyze credential-related activity.
- Correlate events from multiple log sources.
- Identify suspicious system activity.
- Construct provenance graphs.
- Generate investigation and analysis reports.

## 3. Project Structure

```text
credential_detection_project/
│
├── src/
│   ├── credential_detection.py
│   ├── credential_detection_v2.py
│   ├── cross_source_correlation.py
│   ├── graph_correlation.py
│   ├── anomaly_detection.py
│   ├── integrated_analysis.py
│   └── Other investigation scripts
│
├── output/
│   ├── credential_activity_summary.csv
│   ├── credential_activity_detail.csv
│   ├── cross_source_correlation.csv
│   ├── graph_correlation_report.csv
│   └── Other generated reports
│
├── inspect_candidates.py
├── .gitignore
└── README.md
```

## 4. Dataset Information

- Dataset: DARPA OpTC
- Dataset subset: H201
- Operating system: Windows with WSL Ubuntu
- Python environment: Conda (`optc`)

### Dataset Location

Original dataset location on the development system:

```text
/home/yuvaraj/.cache/pidsmaker/datasets/optc_201
```

The dataset is stored separately from the GitHub repository because of its large size.

Team members must download the dataset separately and configure the dataset path on their own systems.

## 5. Project Progress

- [x] Dataset exploration
- [x] Credential activity investigation
- [x] Process activity investigation
- [x] Network activity investigation
- [x] Registry activity investigation
- [x] Cross-source correlation
- [x] Graph correlation
- [x] Initial anomaly detection
- [x] CSV report generation

## 6. Output Reports

The `output/` directory contains generated CSV reports.

| File | Description |
|------|-------------|
| credential_activity_summary.csv | Credential activity summary |
| credential_activity_detail.csv | Detailed credential activity |
| credential_activity_report.csv | Credential investigation report |
| credential_detection_v2.csv | Detection results |
| cross_source_correlation.csv | Correlated log events |
| cross_source_evidence_summary.csv | Evidence summary |
| cross_source_timeline.csv | Correlated activity timeline |
| graph_correlation_report.csv | Graph correlation results |
| integrated_investigation_report.csv | Integrated investigation results |
| isolation_forest_report.csv | Anomaly detection results |
| process_context_report.csv | Process context |
| system_timeline_correlation.csv | System activity timeline |

## 7. GitHub Repository

Repository:

https://github.com/Yuvaraj0037/sems-8_project

### Clone the Repository

```bash
git clone https://github.com/Yuvaraj0037/sems-8_project.git
cd sems-8_project
```

## 8. GitHub File Storage

GitHub contains:

- Python source code
- Project documentation
- Selected CSV reports

Large datasets and generated reports are stored separately.

### Large Files

The following files exceed GitHub's standard 100 MiB per-file limit:

- browser_registry_events.csv
- isolation_forest_report.csv

These files should be shared through Google Drive.

## 9. Git Ignore Configuration

The following files and directories are excluded by default:

```gitignore
optc_201/
data/
output/
*.parquet
*.zip
__pycache__/
*.pyc
.venv/
venv/
.env
```

Selected output files can be added explicitly when needed.

## 10. Updating the Repository

```powershell
git add src/
git add README.md
git commit -m "Update project files"
git push
```

## 11. Team Collaboration

- Use GitHub to share source code.
- Use Google Drive to share large datasets and reports.
- Keep generated outputs separate from source code.
- Review changes before committing.
- Do not upload passwords, tokens or sensitive information.

## 12. Current Status

The project has completed initial investigation, correlation and report-generation stages. Further validation and evaluation are pending.