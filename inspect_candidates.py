import pandas as pd

candidates = [
    "6f38b861-90c4-4994-b88a-f185815f6656",
    "faf898e3-6575-47ba-aa6e-7844d61a716f",
    "e70be9c7-3371-412b-ac4e-efcfad0cf827"
]

def inspect_report(filename, possible_id_columns, title):
    print("\n" + "=" * 80)
    print(title)
    print("=" * 80)

    try:
        df = pd.read_csv(filename, low_memory=False)
    except Exception as e:
        print("Could not load:", e)
        return

    print("Columns:", df.columns.tolist())

    matched = False

    for col in possible_id_columns:
        if col not in df.columns:
            continue

        for candidate in candidates:
            subset = df[
                df[col].astype(str).str.lower().str.strip()
                == candidate.lower()
            ]

            if not subset.empty:
                matched = True
                print(f"\nProcess UUID: {candidate}")
                print(subset.head(20).to_string(index=False))

    if not matched:
        print("No matching UUID found in the specified columns.")

inspect_report(
    "output/credential_activity_detail.csv",
    ["process_uuid"],
    "CREDENTIAL FILE EVENTS"
)

inspect_report(
    "output/graph_correlation_report.csv",
    ["source", "process_uuid"],
    "GRAPH RELATIONSHIPS"
)

inspect_report(
    "output/cross_source_timeline.csv",
    ["process_uuid"],
    "CROSS-SOURCE TIMELINE"
)
