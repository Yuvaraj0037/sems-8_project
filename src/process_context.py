
import pandas as pd
import os

BASE = "/mnt/d/SEM8/credential_detection_project"
INPUT = f"{BASE}/output/integrated_investigation_report.csv"
OUTPUT = f"{BASE}/output/process_context_report.csv"

df = pd.read_csv(INPUT)

def classify_process(path):
    p = str(path).lower().replace("\\", "/")

    if "lwabeat" in p:
        return "TELEMETRY_AGENT_CANDIDATE"

    if "lsass.exe" in p:
        return "WINDOWS_SECURITY_PROCESS"

    if "winlogon.exe" in p:
        return "WINDOWS_LOGON_PROCESS"

    if "svchost.exe" in p:
        return "WINDOWS_SERVICE_HOST"

    if "wmiprvse.exe" in p:
        return "WMI_SERVICE_PROCESS"

    if "cmd.exe" in p or "powershell.exe" in p:
        return "COMMAND_INTERPRETER"

    if "python.exe" in p:
        return "PYTHON_RUNTIME"

    if p in ("unknown", "nan", ""):
        return "UNKNOWN_PROCESS"

    return "OTHER_PROCESS"

df["process_context"] = df["process_path"].apply(classify_process)

df["investigation_interpretation"] = df.apply(
    lambda row:
        "REVIEW_TELEMETRY_ACTIVITY"
        if row["process_context"] == "TELEMETRY_AGENT_CANDIDATE"
        else "REVIEW_SECURITY_EVIDENCE"
        if row["process_context"] in [
            "WINDOWS_SECURITY_PROCESS",
            "WINDOWS_LOGON_PROCESS"
        ]
        else "CONTEXT_REQUIRED",
    axis=1
)

df.to_csv(OUTPUT, index=False)

print("PROCESS CONTEXT CLASSIFICATION")
print("=" * 65)
print(df["process_context"].value_counts().to_string())

print("\nSaved:", OUTPUT)
