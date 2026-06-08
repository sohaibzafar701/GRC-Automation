"""Inspect Lansweeper Excel exports: list columns, flag posture-relevant ones, show samples."""
from __future__ import annotations
import io, sys
from openpyxl import load_workbook

POSTURE_HINTS = {
    "os": ["os", "operating", "version", "build", "servicepack", "sp", "kernel"],
    "patch": ["patch", "hotfix", "update", "kb", "lastscan", "last seen", "lastseen"],
    "software": ["software", "application", "installed", "program", "database", "sql", "oracle"],
    "identity": ["asset", "name", "fqdn", "dns", "ip", "mac", "serial", "domain"],
}

def analyze(path: str):
    print("\n" + "#" * 80)
    print("FILE:", path)
    print("#" * 80)
    wb = load_workbook(path, read_only=True, data_only=True)
    print("SHEETS:", wb.sheetnames)
    for ws in wb.worksheets:
        rows = ws.iter_rows(values_only=True)
        headers = [str(h).strip() if h is not None else "" for h in next(rows, [])]
        headers = [h for h in headers if h]
        print(f"\n--- sheet '{ws.title}'  ({ws.max_row} rows x {len(headers)} cols) ---")
        print("COLUMNS:")
        for h in headers:
            tags = [cat for cat, hints in POSTURE_HINTS.items()
                    if any(hint in h.lower() for hint in hints)]
            tag = ("  <= " + ",".join(tags)) if tags else ""
            print(f"   - {h}{tag}")
        # first 2 data rows as dict
        sample = []
        for r in rows:
            row = {headers[i]: r[i] for i in range(min(len(headers), len(r))) if headers[i]}
            if any(v not in (None, "") for v in row.values()):
                sample.append(row)
            if len(sample) >= 2:
                break
        for i, s in enumerate(sample, 1):
            print(f"\nSAMPLE ROW {i}:")
            for k, v in s.items():
                vs = str(v)
                if len(vs) > 70:
                    vs = vs[:70] + "..."
                print(f"   {k}: {vs}")
        break  # first sheet only
    wb.close()

if __name__ == "__main__":
    for p in sys.argv[1:]:
        try:
            analyze(p)
        except Exception as e:  # noqa: BLE001
            print("ERROR", p, type(e).__name__, str(e)[:200])
